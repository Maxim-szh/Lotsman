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
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
	"golang.org/x/net/netutil"
	"golang.org/x/net/publicsuffix"
)

type config struct {
	quic, cdn                                            string
	cut                                                  bool
	pair, assets                                         bool
	pilot                                                string
	connectOnly                                          string
	guarded                                              bool
	listen, client, device, socks, direct, a, b, exclude string
}

func (cfg config) build() (*controller, error) {
	invalid := errors.New("invalid policy or transport")
	if (cfg.device == "") == (cfg.socks == "") || cfg.device != "" && cfg.device == cfg.direct || cfg.socks != "" && (!netpath.Loopback(cfg.socks) || cfg.socks == cfg.listen) {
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
		ip, err := netip.ParseAddr(cfg.client)
		addr, ae := netip.ParseAddrPort(cfg.listen)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || ae != nil || !addr.Addr().Is4() || !addr.Addr().IsUnspecified() || addr.Port() < 1024 {
			return nil, invalid
		}
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	if netpath.Bind(d, cfg.direct) != nil || netpath.Bind(&net.Dialer{}, cfg.device) != nil {
		return nil, invalid
	}
	c := &controller{monitor: true, routeScope: keyOf(strings.Join([]string{cfg.device, cfg.socks, cfg.direct, cfg.a, cfg.b}, "|"))}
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
	c.cut = cfg.cut
	c.cutSlot = make(chan struct{}, 1)
	c.pair = cfg.pair
	c.assets = cfg.assets
	c.lookup = net.DefaultResolver.LookupNetIP
	c.controls = [2]string{cfg.a, cfg.b}
	// Three simultaneous names can each have eight public addresses.
	// Always use the same bound, even with peer discovery disabled.
	c.check = c.probeQueue(checkTLS)

	c.direct = func(ip netip.Addr) gate.Dial {
		t := c.timeout()
		dd := *d
		dd.Timeout = t
		return netpath.DialIP(&dd, ip)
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
		relay.ServeTunnel(w, q, c.choose(ips, new(atomic.Pointer[netip.Addr])))
		return
	}
	r, err := c.target(h, ips, ips[0])
	if err != nil {
		http.Error(w, "unavailable", 502)
		return
	}
	r.ServeHTTP(w, q)
}

const version = "v0.2.0-beta"

func run() error {
	showVersion := flag.Bool("version", false, "print Lotsman version and exit")
	policy := flag.String("policy", "", "optional profile file in owner-only directory")
	state := flag.String("history", "", "optional history file inside owner-only directory")
	socket := flag.String("admin", "", "private Unix control socket")
	method := flag.String("ctl", "", "status, diagnose, recheck, preview or apply")
	var cfg config
	flag.BoolVar(&cfg.guarded, "nft-lease", false, "maintain the dedicated ip lotsman active TPROXY set")
	flag.StringVar(&cfg.quic, "quic-dedicated", "", "opt-in TPROXY fallback for confirmed host=dedicated-IPv4 pairs")
	flag.StringVar(&cfg.cdn, "cdn-hosts", "", "exact external asset hosts eligible for independent checks")
	flag.BoolVar(&cfg.cut, "verify-cuts", false, "verify repeated post-TLS interruptions with anonymous public root GETs")
	flag.BoolVar(&cfg.pair, "site-pair", false, "independently probe the apex/www companion after a network failure")
	flag.BoolVar(&cfg.assets, "discover-assets", false, "inspect a separate public root page after promotion")
	flag.StringVar(&cfg.pilot, "tproxy-only", "", "restrict alternate routing to exact names during a TPROXY test")
	flag.StringVar(&cfg.connectOnly, "connect-only", "", "restrict local CONNECT to listed exact public hostnames")
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:18082", "loopback CONNECT address or 0.0.0.0:port for Linux TPROXY")
	flag.StringVar(&cfg.client, "tproxy-client", "", "enable Linux TPROXY for one private IPv4 client")
	flag.StringVar(&cfg.device, "vpn-interface", "", "existing Linux tunnel device")
	flag.StringVar(&cfg.direct, "direct-interface", "", "optional physical device for direct connections")
	flag.StringVar(&cfg.socks, "socks", "", "local SOCKS5 address without credentials")
	flag.StringVar(&cfg.a, "control-a", "", "first independent HTTPS control")
	flag.StringVar(&cfg.b, "control-b", "", "second independent HTTPS control")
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
	c, err := cfg.build()
	if err != nil {
		return err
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	finish := c.maintenance(ctx, *state)
	defer finish()
	if *socket != "" {
		l, e := c.admin(*socket)
		if e != nil {
			return e
		}
		defer l.Close()
	}
	if cfg.client != "" {
		return c.transparent(ctx, cfg)
	}
	ln, err := net.Listen("tcp4", cfg.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	context.AfterFunc(ctx, func() { ln.Close() })
	srv := http.Server{Handler: c, ReadHeaderTimeout: 4 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	err = srv.Serve(netutil.LimitListener(ln, 32))
	if ctx.Err() != nil {
		return nil
	}
	return err
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Lotsman stopped. Check flags, interfaces and listener.")
		os.Exit(1)
	}
}
