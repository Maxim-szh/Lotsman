// Package resolver serves loopback DNS with atomic route snapshots.
package resolver

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"

	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"example.org/lotsman/internal/direct"
	"github.com/miekg/dns"
)

var invalid = errors.New("invalid DNS data")
var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

type names map[string]bool
type resolver struct {
	selector  *selector
	legacyTTL bool
	quality   *Quality
	denyPath  string
	routes    atomic.Pointer[snapshot]
	real      bool

	path    string
	clients []*http.Client
	urls    []string
	fake    string
	limit   chan struct{}
}

func (s *resolver) reload() error {
	if s.real {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil || len(b) > 16384 {
		return invalid
	}
	n := names{}
	for _, v := range strings.Fields(string(b)) {
		parts := strings.Split(v, ".")
		if len(parts) < 2 || len(parts) > 6 || len(v) > 90 || n[v] || (reserved(v) && !strings.HasSuffix(v, ".invalid")) || net.ParseIP(v) != nil || strings.HasSuffix(v, ".local") || strings.HasSuffix(v, ".lan") || strings.HasSuffix(v, ".arpa") {
			return invalid
		}
		for _, l := range parts {
			if !label.MatchString(l) || strings.HasPrefix(l, "xn--") {
				return invalid
			}
		}
		// An older writer stores a .invalid placeholder even with no active sites.
		// Never send that sentinel to either upstream.
		n[v] = true
	}
	if len(n) == 0 || len(n) > 65 {
		return invalid
	}

	for v := range n {
		if strings.HasSuffix(v, ".invalid") {
			delete(n, v)
		}
	}
	roots, err := loadRoots(s.path, n)
	if err != nil {
		return err
	}
	deny, err := direct.Read(s.denyPath)
	if err != nil {
		return err
	}
	s.routes.Store(&snapshot{deny: deny, exact: n, roots: roots})
	return nil
}
func public(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "198.18.0.0/15", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(prefix).Contains(a) {
			return false
		}
	}
	return true
}
func client(u *url.URL, bootstrap []string) *http.Client {
	t := &http.Transport{ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 6, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 4 * time.Second, MaxResponseHeaderBytes: 16384, DisableCompression: true}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host := u.Hostname()
		dial := net.Dialer{Timeout: 1800 * time.Millisecond}
		if ip := net.ParseIP(host); ip != nil {
			if !public(ip) {
				return nil, invalid
			}
			return dial.DialContext(ctx, "tcp4", net.JoinHostPort(host, "443"))
		}
		for _, server := range bootstrap {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(host), dns.TypeA)
			c := dns.Client{Timeout: 1100 * time.Millisecond}
			msg, _, err := c.ExchangeContext(ctx, q, net.JoinHostPort(server, "53"))
			if err != nil || !matches(q, msg) {
				continue
			}
			for _, rr := range msg.Answer {
				a, ok := rr.(*dns.A)
				if !ok || !public(a.A) {
					continue
				}
				conn, err := dial.DialContext(ctx, "tcp4", net.JoinHostPort(a.A.String(), "443"))
				if err == nil {
					return conn, nil
				}
			}
		}
		return nil, invalid
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func matches(q, r *dns.Msg) bool {
	if r == nil || !r.Response || r.Opcode != dns.OpcodeQuery || q.Id != r.Id || len(q.Question) != 1 || len(r.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return strings.EqualFold(a.Name, b.Name) && a.Qtype == b.Qtype && a.Qclass == b.Qclass
}
func (s *resolver) doh(ctx context.Context, i int, q *dns.Msg, wire []byte) *dns.Msg {
	req, err := http.NewRequestWithContext(ctx, "POST", s.urls[i], bytes.NewReader(wire))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := s.clients[i].Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.EqualFold(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]), "application/dns-message") {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(b) > 65535 {
		return nil
	}
	r := new(dns.Msg)
	if r.Unpack(b) != nil || !matches(q, r) || r.Truncated || r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused {
		return nil
	}
	return r
}
func (s *resolver) resolve(ctx context.Context, q *dns.Msg) *dns.Msg {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	question := q.Question[0]
	host := strings.ToLower(strings.TrimSuffix(question.Name, "."))
	if host == "invalid" || strings.HasSuffix(host, ".invalid") {
		return new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	}
	if s.routed(host) {
		c := dns.Client{Timeout: 1500 * time.Millisecond}
		r, _, err := c.ExchangeContext(ctx, q, s.fake)
		if err == nil && matches(q, r) && r.Truncated {
			c.Net = "tcp"
			r, _, err = c.ExchangeContext(ctx, q, s.fake)
		}
		if err != nil || !matches(q, r) {
			return nil
		}
		if question.Qtype == dns.TypeA {
			if len(r.Answer) == 0 {
				return nil
			}
			for _, rr := range r.Answer {
				a, ok := rr.(*dns.A)
				if !ok || !netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr(a.A.String())) {
					return nil
				}
			}
		}
		if question.Qtype == dns.TypeAAAA || question.Qtype == dns.TypeHTTPS || question.Qtype == dns.TypeSVCB {
			return new(dns.Msg).SetReply(q)
		}
		return r
	}
	query := q.Copy()
	query.Id = 0
	wire, err := query.Pack()
	if err != nil {
		return nil
	}
	ch := make(chan *dns.Msg, len(s.clients))
	for i := range s.clients {
		go func() { ch <- s.doh(ctx, i, query, wire) }()
	}
	if question.Qtype == dns.TypeA && s.selector != nil && host == s.selector.host {
		r := s.selector.pick(ctx, q, ch, len(s.clients))
		if r != nil {
			r.Id = q.Id
			capTTL(r, 30)
		}
		return r
	}
	for range s.clients {
		select {
		case r := <-ch:
			if r != nil {
				r.Id = q.Id
				if s.legacyTTL {
					capTTL(r, 30)
				}
				if question.Qtype == dns.TypeA {
					s.quality.orderAnswer(host, r)
				}
				return r
			}
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}
func (s *resolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	fail := func() { _ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)) }
	select {
	case s.limit <- struct{}{}:
		defer func() { <-s.limit }()
	default:
		fail()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6500*time.Millisecond)
	defer cancel()
	r := s.resolve(ctx, q)
	if r == nil {
		fail()
		return
	}
	r.Compress = true
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := 512
		if x := q.IsEdns0(); x != nil {
			size = min(4096, max(size, int(x.UDPSize())))
		}
		r.Truncate(size)
	}
	_ = w.WriteMsg(r)
}
func run(args []string) error {
	flags := flag.NewFlagSet("resolver", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	qualityHost := flags.String("quality-host", "", "exact hostname for IPv4 TCP/443 selection")
	legacyTTL := flags.Bool("legacy-ttl", false, "keep the previous 30 second TTL cap")
	denyPath := flags.String("direct-file", "", "protected DNS suffixes, one per line")
	real := flags.Bool("real", false, "use upstream addresses for every name, without FakeIP")
	dir := flags.String("dir", "./config", "config directory")
	port := flags.String("port", "15353", "loopback port")
	fake := flags.String("fake", "127.0.0.1:5354", "existing FakeIP DNS on IPv4 loopback")
	if flags.Parse(args) != nil {
		return invalid
	}
	endpoint, err := netip.ParseAddrPort(*fake)
	if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || flags.NArg() != 0 {
		return invalid
	}
	listen, err := netip.ParseAddrPort("127.0.0.1:" + *port)
	if err != nil || listen.Port() == 0 || listen == endpoint {
		return invalid
	}
	s, err := loadResolver(*dir, *denyPath, *real, endpoint)
	if err != nil {
		return err
	}
	if err := Configure(s, nil, *qualityHost, *legacyTTL); err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			_ = s.reload()
		}
	}()
	errs := make(chan error, 2)
	for _, proto := range []string{"udp4", "tcp4"} {
		srv := &dns.Server{Addr: net.JoinHostPort("127.0.0.1", *port), Net: proto, Handler: s, UDPSize: 4096, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second}
		go func() { errs <- srv.ListenAndServe() }()
	}
	return <-errs
}
func Main(args []string) {
	log.SetOutput(io.Discard)
	if run(args) != nil {
		os.Stderr.WriteString("Check config, endpoints and listener availability.\n")
		os.Exit(1)
	}
}

func loadResolver(dir, denyPath string, real bool, endpoint netip.AddrPort) (*resolver, error) {
	b, err := os.ReadFile(dir + "/upstreams")
	if err != nil {
		return nil, err
	}
	cfg := strings.Fields(string(b))
	if len(cfg) != 4 {
		return nil, invalid
	}
	for _, ip := range cfg[2:] {
		if !public(net.ParseIP(ip)) {
			return nil, invalid
		}
	}
	s := &resolver{denyPath: denyPath, real: real, path: dir + "/domains", fake: endpoint.String(), limit: make(chan struct{}, 64)}
	for _, raw := range cfg[:2] {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Path != "/dns-query" || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
			return nil, invalid
		}
		s.clients = append(s.clients, client(u, cfg[2:]))
		s.urls = append(s.urls, raw)
	}
	if s.reload() != nil {
		return nil, invalid
	}

	return s, nil
}

// RealLookup reuses the DoH implementation without another listener or FakeIP.
func RealLookup(dir string) (func(context.Context, string, string) ([]netip.Addr, error), error) {
	lookup, _, err := SharedLookup(dir)
	return lookup, err
}

// SharedLookup shares the DoH connections and concurrency budget between
// ordinary DNS and verification. The lookup never sees synthetic answers.
func SharedLookup(dir string) (func(context.Context, string, string) ([]netip.Addr, error), dns.Handler, error) {
	s, err := loadResolver(dir, "", true, netip.AddrPort{})
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip4" || !dns.IsFqdn(name) {
			return nil, invalid
		}
		select {
		case s.limit <- struct{}{}:
			defer func() { <-s.limit }()
		default:
			return nil, invalid
		}
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		return addresses(name, s.resolve(child, q))
	}, s, nil
}
func addresses(name string, r *dns.Msg) ([]netip.Addr, error) {
	if r == nil || r.Rcode != dns.RcodeSuccess || r.Truncated || len(r.Answer) > 64 {
		return nil, invalid
	}
	for range 12 {
		next := ""
		var out []netip.Addr
		for _, rr := range r.Answer {
			if rr.Header().Class != dns.ClassINET || !strings.EqualFold(rr.Header().Name, name) {
				continue
			}
			switch v := rr.(type) {
			case *dns.CNAME:
				if next != "" {
					return nil, invalid
				}
				next = v.Target
			case *dns.A:
				ip, ok := netip.AddrFromSlice(v.A.To4())
				if !ok || !public(v.A) {
					return nil, invalid
				}
				out = append(out, ip)
			}
		}
		if next == "" && len(out) > 0 {
			return out, nil
		}
		if next == "" || len(out) > 0 {
			return nil, invalid
		}
		name = next
	}
	return nil, invalid
}

// Configure applies shared settings before starting either DNS listener.
func Configure(handler dns.Handler, q *Quality, qualityHost string, legacyTTL bool) error {
	s, ok := handler.(*resolver)
	if !ok {
		return invalid
	}
	s.quality = q
	s.legacyTTL = legacyTTL
	if qualityHost != "" {
		h := strings.ToLower(strings.TrimSuffix(qualityHost, "."))
		if len(h) > 253 || !strings.Contains(h, ".") || reserved(h) || net.ParseIP(h) != nil {
			return invalid
		}
		for _, part := range strings.Split(h, ".") {
			if !label.MatchString(part) {
				return invalid
			}
		}
		s.selector = newSelector(h)
	}
	return nil
}
