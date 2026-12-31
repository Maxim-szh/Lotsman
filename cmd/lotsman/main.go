// Lotsman selects an upstream independently for each requested HTTPS name.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/direct"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
	"example.org/lotsman/internal/resolver"
	"golang.org/x/net/netutil"
	"golang.org/x/net/publicsuffix"
)

type config struct {
	aliasPlanPath                                        string
	releaseStalled                                       bool
	lookupDNS                                            string
	detect                                               bool
	relayUDP                                             bool
	extra                                                string
	ingress, sports, destinations                        string
	directFile                                           string
	aliasDNS                                             string
	quic, cdn                                            string
	cut                                                  bool
	pair, assets                                         bool
	pilot                                                string
	connectOnly                                          string
	guarded                                              bool
	listen, client, device, socks, direct, a, b, exclude string
}

// Keep the managed pilot single-client. The static lease can admit up to
// 16 explicitly named clients sharing the same ingress and routing policy.
func (cfg config) clients() ([]netip.Addr, error) {
	names := strings.Split(cfg.client, ",")
	if len(names) > 16 || (len(names) > 1 && (cfg.ingress != "" || !cfg.guarded || cfg.pilot != "")) {
		return nil, os.ErrInvalid
	}
	seen := make(map[netip.Addr]bool)
	var clients []netip.Addr
	for _, raw := range names {
		ip, e := netip.ParseAddr(raw)
		if e != nil || !ip.Is4() || !ip.IsPrivate() || seen[ip] {
			return nil, os.ErrInvalid
		}
		clients = append(clients, ip)
		seen[ip] = true
	}
	return clients, nil
}
func (cfg config) build() (*controller, error) {
	invalid := errors.New("invalid policy or transport")
	if (cfg.ingress != "" || cfg.sports != "" || cfg.destinations != "") && (cfg.client == "" || cfg.ingress == "" || cfg.sports == "" || cfg.destinations == "") {
		return nil, invalid
	}
	if (cfg.device == "") == (cfg.socks == "") || cfg.device != "" && cfg.device == cfg.direct || cfg.socks != "" && (!netpath.Loopback(cfg.socks) || sameListener(cfg.listen, cfg.socks)) {
		return nil, invalid
	}
	if !netpath.Hostname(cfg.a) || !netpath.Hostname(cfg.b) {
		return nil, invalid
	}
	a, e := publicsuffix.EffectiveTLDPlusOne(cfg.a)
	b, f := publicsuffix.EffectiveTLDPlusOne(cfg.b)
	if e != nil || f != nil || a == b {
		return nil, invalid
	}
	if cfg.client == "" {
		if cfg.guarded {
			return nil, invalid
		}
		if !netpath.Loopback(cfg.listen) {
			return nil, invalid
		}
	} else {
		_, err := cfg.clients()
		addr, ae := netip.ParseAddrPort(cfg.listen)
		if err != nil || ae != nil || !addr.Addr().Is4() || !addr.Addr().IsUnspecified() || addr.Port() < 1024 {
			return nil, invalid
		}
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	if netpath.Bind(d, cfg.direct) != nil || netpath.Bind(&net.Dialer{}, cfg.device) != nil {
		return nil, invalid
	}
	c := &controller{monitor: true, routeScope: keyOf(strings.Join([]string{cfg.device, cfg.socks, cfg.direct, cfg.a, cfg.b}, "|"))}
	bypass, err := direct.Read(cfg.directFile)
	if err != nil {
		return nil, invalid
	}
	c.bypass.Store(&bypass)
	if cfg.extra != "" {
		if cfg.socks == "" {
			return nil, invalid
		}
		seen := map[string]bool{cfg.socks: true}
		for _, ep := range strings.Split(cfg.extra, ",") {
			if seen[ep] || !netpath.Loopback(ep) || sameListener(cfg.listen, ep) || len(c.extra) >= 5 {
				return nil, invalid
			}
			seen[ep] = true
			c.extra = append(c.extra, ep)
		}
		c.routeScope = keyOf(c.routeScope + "|" + cfg.extra)
	}
	c.transport = "SOCKS5"
	if cfg.device != "" {
		c.transport = "VPN"
	}
	if cfg.connectOnly != "" {
		if cfg.client != "" {
			return nil, invalid
		}
		c.connectOnly = make(map[string]bool)
		for _, h := range strings.Split(cfg.connectOnly, ",") {
			if !netpath.Hostname(h) {
				return nil, invalid
			}
			c.connectOnly[h] = true
		}
	}
	if cfg.pilot != "" {
		if cfg.client == "" {
			return nil, invalid
		}
		c.connectOnly = map[string]bool{}
		for _, h := range strings.Split(cfg.pilot, ",") {
			if !netpath.Hostname(h) {
				return nil, invalid
			}
			c.connectOnly[h] = true
		}
	}
	if cfg.releaseStalled && (!cfg.cut || cfg.client == "") {
		return nil, invalid
	}
	c.releaseStalled = cfg.releaseStalled
	c.cut = cfg.cut
	c.cutSlot = make(chan struct{}, 1)
	c.pair = cfg.pair
	c.assets = cfg.assets
	c.lookup = net.DefaultResolver.LookupNetIP
	if cfg.lookupDNS != "" {
		if !netpath.Loopback(cfg.lookupDNS) || sameListener(cfg.listen, cfg.lookupDNS) || cfg.socks == cfg.lookupDNS || slices.Contains(c.extra, cfg.lookupDNS) {
			return nil, invalid
		}
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if network != "udp" && network != "tcp" {
				return nil, os.ErrInvalid
			}
			return (&net.Dialer{}).DialContext(ctx, network+"4", cfg.lookupDNS)
		}}
		c.lookup = resolver.LookupNetIP
		c.routeScope = keyOf(c.routeScope + "|" + cfg.lookupDNS)
	}
	c.controls = [2]string{cfg.a, cfg.b}
	// Three simultaneous names can each have eight public addresses.
	// Always use the same bound, even with peer discovery disabled.
	c.check = c.probeQueue(checkTLS)

	c.direct = func(ip netip.Addr) gate.Dial {
		t := c.timeout()
		dd := *d
		return func(ctx context.Context) (net.Conn, error) {
			attempt := dd
			attempt.Timeout = t
			if budget, ok := ctx.Value(budgetKey{}).(time.Duration); ok && budget >= 1300*time.Millisecond {
				attempt.Timeout = min(t, budget-100*time.Millisecond)
			}
			return netpath.DialIP(&attempt, ip)(ctx)
		}
	}
	c.alternate = func(ip netip.Addr) gate.Dial {
		return func(ctx context.Context) (net.Conn, error) {
			dial, err := netpath.Alternate(cfg.socks, cfg.device, ip)
			if err != nil {
				return nil, err
			}
			return dial(ctx)
		}
	}
	if cfg.exclude != "" {
		for _, s := range strings.Split(cfg.exclude, ",") {
			if !netpath.Hostname(s) {
				return nil, invalid
			}
			c.exclude = append(c.exclude, s)
		}
	}
	if cfg.cdn != "" {
		if !cfg.assets {
			return nil, invalid
		}
		c.cdn = map[string]bool{}
		for _, h := range strings.Split(cfg.cdn, ",") {
			if c.excluded(h) || len(c.cdn) >= 32 {
				return nil, invalid
			}
			c.cdn[h] = true
		}
	}
	if cfg.aliasPlanPath != "" {
		if cfg.quic != "" || cfg.aliasDNS == "" || !cfg.guarded || !cfg.relayUDP || cfg.detect || cfg.ingress != "" {
			return nil, invalid
		}
		return c, nil
	}
	if err := c.configureQUIC(cfg); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *controller) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Connection", "close")
	h, port, e := net.SplitHostPort(q.RequestURI)
	if (c.connectOnly != nil && !c.connectOnly[h]) || e != nil || port != "443" || !netpath.PublicName(h) || q.RequestURI != h+":443" || q.Host != q.RequestURI || q.Method != http.MethodConnect || q.ProtoMajor != 1 || q.ContentLength != 0 || len(q.TransferEncoding) > 0 {
		http.Error(w, "denied", 403)
		return
	}
	ips := c.resolve(q.Context(), h)
	if len(ips) == 0 {
		http.Error(w, "no public address", 502)
		return
	}
	if c.excluded(h) {
		relay.ServeTunnel(w, q, c.bypassDial(c.choose(h, ips, new(atomic.Pointer[netip.Addr])), false, false))
		return
	}
	r, err := c.target(h, ips, ips[0])
	if err != nil {
		http.Error(w, "unavailable", 502)
		return
	}
	r.ServeWithDial(w, q, func(ctx context.Context) (net.Conn, error) {
		return c.openConnect(context.WithValue(ctx, foregroundKey{}, true), h, ips, r)
	})
}

// Unlike transparent TCP, CONNECT specifies a name and has no client-pinned IP.
// Rebuild at most once from a fresh, fully validated answer, before any tunnel data.
func (c *controller) openConnect(ctx context.Context, h string, ips []netip.Addr, r *relay.Relay) (net.Conn, error) {
	var changed atomic.Bool
	if err := r.Prepare(context.WithValue(ctx, rotationKey{}, &changed)); err != nil {
		return nil, err
	}
	if !changed.Load() || r.BackupActive() {
		return r.Open(ctx)
	}
	c.stats.Lock()
	c.stats.total.DNSRechecks++
	c.stats.Unlock()
	fresh := c.resolve(ctx, h)
	if len(fresh) == 0 || slices.Equal(fresh, ips) || c.excluded(h) || ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	next, err := c.target(h, fresh, fresh[0])
	if err != nil {
		return nil, err
	}
	conn, err := next.Open(ctx)
	if err == nil {
		c.stats.Lock()
		c.stats.total.DNSRecovered++
		c.stats.Unlock()
	}
	return conn, err
}

const version = "v0.4.0-beta"

func run() error {
	showVersion := flag.Bool("version", false, "print Lotsman version and exit")
	manage := flag.Bool("admin-only", false, "serve the private management socket without any IP listener or routing")
	services := flag.String("services", "", "optional private manual rules file; enable confirmed service names")
	policy := flag.String("policy", "", "optional profile file in owner-only directory")
	state := flag.String("history", "", "optional history file inside owner-only directory")
	socket := flag.String("admin", "", "private Unix control socket")
	method := flag.String("ctl", "", "status, metrics, diagnose, recheck, preview or apply")
	var cfg config
	flag.BoolVar(&cfg.guarded, "nft-lease", false, "maintain the dedicated ip lotsman active TPROXY set")
	overrides := flag.String("parent-overrides", "", "private file of exact manual names overriding only their immediate parent suffix")
	checkPlan := flag.Bool("check-plan", false, "validate staged rules with public DNS, then exit without sockets or routes")
	localDNS := flag.String("local-dns", "", "serve real DNS alongside CONNECT on IPv4 loopback")
	qualityHost := flag.String("quality-host", "", "optional exact host for TCP selection in shared DNS")
	legacyTTL := flag.Bool("legacy-ttl", false, "cap shared DNS TTL at 30s")
	combined := flag.Bool("combined-dns", false, "serve ordinary DoH lookups alongside active aliases on the lab listener")
	embedded := flag.String("embedded-dns", "", "directory with trusted DoH upstreams for internal real-address lookups")
	flag.StringVar(&cfg.lookupDNS, "lookup-dns", "", "optional loopback DNS for controller verification only")
	flag.BoolVar(&cfg.detect, "quic-detect", false, "schedule checks from dedicated QUIC Initial destinations")
	flag.BoolVar(&cfg.relayUDP, "quic-relay", false, "forward UDP/443 on dedicated confirmed targets via a confirmed UDP-capable exit")
	flag.StringVar(&cfg.aliasPlanPath, "alias-plan", "", "private staged address plan for isolated guarded relays")
	flag.StringVar(&cfg.aliasDNS, "quic-alias-dns", "", "lab only: alias DNS on an explicit IPv4 loopback endpoint")
	flag.StringVar(&cfg.quic, "quic-dedicated", "", "opt-in TPROXY fallback for confirmed host=dedicated-IPv4 pairs")
	flag.StringVar(&cfg.cdn, "cdn-hosts", "", "exact external asset hosts eligible for independent checks")
	flag.BoolVar(&cfg.releaseStalled, "release-stalled", false, "allow a client retry after verified truncation on a still-idle transparent connection")
	flag.BoolVar(&cfg.cut, "verify-cuts", false, "verify repeated post-TLS interruptions with anonymous public root GETs")
	flag.BoolVar(&cfg.pair, "site-pair", false, "independently probe the apex/www companion after a network failure")
	flag.BoolVar(&cfg.assets, "discover-assets", false, "inspect a separate public root page after promotion")
	flag.StringVar(&cfg.ingress, "pilot-ingress", "", "manage a bounded Linux pilot on this interface")
	flag.StringVar(&cfg.destinations, "pilot-ips", "", "explicit public IPv4 subset for the managed pilot")
	flag.StringVar(&cfg.sports, "pilot-ports", "", "reserved test source port range (maximum 16)")
	flag.StringVar(&cfg.pilot, "tproxy-only", "", "restrict alternate routing to exact names during a TPROXY test")
	flag.StringVar(&cfg.connectOnly, "connect-only", "", "restrict local CONNECT to listed exact public hostnames")
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:18082", "loopback CONNECT address or 0.0.0.0:port for Linux TPROXY")
	flag.StringVar(&cfg.client, "tproxy-client", "", "enable Linux TPROXY for exact private IPv4 clients separated by commas")
	flag.StringVar(&cfg.device, "vpn-interface", "", "existing Linux tunnel device")
	flag.StringVar(&cfg.direct, "direct-interface", "", "optional physical device for direct connections")
	flag.StringVar(&cfg.extra, "socks-extra", "", "up to five more local SOCKS5 endpoints separated by commas")
	flag.StringVar(&cfg.socks, "socks", "", "local SOCKS5 address without credentials")
	flag.StringVar(&cfg.a, "control-a", "", "first independent HTTPS control")
	flag.StringVar(&cfg.b, "control-b", "", "second independent HTTPS control")
	flag.StringVar(&cfg.directFile, "direct-file", "", "protected DNS suffixes, one per line")
	flag.StringVar(&cfg.exclude, "direct-only", "", "comma-separated public suffixes to keep direct")
	flag.Parse()
	if *showVersion {
		fmt.Println("Lotsman", version)
		return nil
	}
	if flag.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	if *method != "" {
		return command(*socket, *method)
	}
	if *checkPlan && (cfg.aliasPlanPath == "" || *services == "") {
		return os.ErrInvalid
	}
	c, err := cfg.build()
	if err != nil {
		return err
	}
	if *localDNS != "" && (!netpath.Loopback(*localDNS) || *localDNS == cfg.listen || *embedded == "" || *manage || *combined || cfg.client != "" || cfg.guarded || cfg.relayUDP || *checkPlan) {
		return os.ErrInvalid
	}
	if (*qualityHost != "" || *legacyTTL) && !*combined && *localDNS == "" {
		return os.ErrInvalid
	}
	if *combined && (*embedded == "" || cfg.aliasDNS == "" || *manage || !cfg.relayUDP) {
		return os.ErrInvalid
	}
	if *embedded != "" {
		if cfg.lookupDNS != "" || *manage {
			return os.ErrInvalid
		}
		if *combined || *localDNS != "" {
			c.lookup, c.ordinaryDNS, err = resolver.SharedLookup(*embedded)
			if err == nil {
				err = resolver.Configure(c.ordinaryDNS, &c.quality, *qualityHost, *legacyTTL)
			}
		} else {
			c.lookup, err = resolver.RealLookup(*embedded)
		}
		if err != nil {
			return err
		}
		c.routeScope = keyOf(c.routeScope + "|embedded|" + *embedded)
	}
	if *services != "" {
		if *services == *policy || *services == *state || *services == *socket {
			return os.ErrInvalid
		}
		if err = c.loadServices(*services); err != nil {
			return err
		}
	}
	if *overrides != "" {
		if (cfg.aliasPlanPath == "" && *localDNS == "") || c.readOverrides(*overrides) != nil {
			return os.ErrInvalid
		}
	}
	if *policy != "" {
		if *policy == *state || *policy == *socket {
			return os.ErrInvalid
		}
		if err = c.loadPolicy(*policy); err != nil {
			return err
		}
	}
	if *state != "" {
		c.persistHistory = true
		if *state == *socket {
			return os.ErrInvalid
		}
		if err = privateDir(filepath.Dir(*state)); err != nil {
			return err
		}
		if err = c.stats.load(*state); err != nil {
			return err
		}
	}
	if cfg.aliasPlanPath != "" {
		if *manage || (*embedded == "" && cfg.lookupDNS == "") {
			return os.ErrInvalid
		}
		cfg.quic, err = c.plannedPairs(cfg.aliasPlanPath)
		if err != nil {
			return err
		}
		if err = c.configureQUIC(cfg); err != nil {
			return err
		}
	}
	if *checkPlan {
		excluded, usable := 0, 0
		for h := range c.manual {
			if c.excluded(h) {
				excluded++
				continue
			}
			for _, owner := range c.dedicated {
				if owner == h {
					usable++
					break
				}
			}
		}
		fmt.Printf("loaded=%d eligible=%d excluded=%d unresolved=%d\n", len(c.manual), usable, excluded, len(c.manual)-usable-excluded)
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.directFile != "" {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hup:
					if !c.reloadDirect(cfg.directFile) {
						fmt.Fprintln(os.Stderr, "Invalid exclusions. New automatic decisions disabled until successful reload.")
					}
				}
			}
		}()
	}
	if *manage {
		if *socket == "" || cfg.client != "" || cfg.guarded || cfg.detect || cfg.relayUDP {
			return os.ErrInvalid
		}
		c.transport = "Планирование · перехват выключен"
	}
	finish := c.maintenance(ctx, *state)
	defer finish()
	if *socket != "" {
		l, e := c.admin(*socket)
		if e != nil {
			return e
		}
		defer l.Close()
	}
	if *manage {
		<-ctx.Done()
		return nil
	}
	if cfg.client != "" {
		return c.transparent(ctx, cfg)
	}
	ln, err := net.Listen("tcp4", cfg.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	if *localDNS != "" {
		closeDNS, e := c.serveAliasDNS(*localDNS, func() { ln.Close() })
		if e != nil {
			return e
		}
		defer closeDNS()
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	srv := http.Server{Handler: c, ReadHeaderTimeout: 4 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	err = srv.Serve(netutil.LimitListener(ln, 32))
	if ctx.Err() != nil {
		return nil
	}
	return err
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "stage" {
		if len(os.Args) != 3 || stagePlan(os.Args[2]) != nil {
			fmt.Fprintln(os.Stderr, "invalid or conflicting staging plan")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "feed" {
		if len(os.Args) != 3 || os.Geteuid() != 0 {
			os.Exit(1)
		}
		dir := filepath.Join(feedRoot, "transport")
		state := "/var/run/lotsman/feed.json"
		var e error
		switch os.Args[2] {
		case "watch":
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			e = watchFeed(ctx, dir, state, feedCommand)
			cancel()
		case "metrics":
			e = feedMetrics(os.Stdout, state)
		default:
			e = updateFeed(dir, os.Args[2], feedCommand)
		}
		if e != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "resolver" {
		resolver.Main(os.Args[2:])
		return
	}
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Lotsman stopped. Check flags, interfaces and listener.")
		os.Exit(1)
	}
}

func sameListener(bind, endpoint string) bool {
	a, e := netip.ParseAddrPort(bind)
	b, f := netip.ParseAddrPort(endpoint)
	return e == nil && f == nil && a.Port() == b.Port() && (a.Addr().IsUnspecified() || a.Addr() == b.Addr())
}
