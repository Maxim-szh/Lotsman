package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

var ip = netip.MustParseAddr("1.1.1.1")

func baseConfig() config {
	return config{listen: "127.0.0.1:18082", socks: "127.0.0.1:1080", a: "one.example.org", b: "two.example.net"}
}
func fixture(t *testing.T) *controller {
	t.Helper()
	c, e := baseConfig().build()
	if e != nil {
		t.Fatal(e)
	}
	c.monitor = false
	c.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	c.direct = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) { return nil, errors.New("direct") }
	}
	c.alternate = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) { return nil, errors.New("alternate") }
	}
	c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if h == "example.com" {
			_, err := d(ctx)
			if err != nil && err.Error() == "direct" {
				return false, gate.EarlyReset
			}
		}
		return true, gate.Inconclusive
	}
	return c
}
func TestGuard(t *testing.T) {
	for _, change := range []func(*config){
		func(x *config) { x.listen = "0.0.0.0:18082" },
		func(x *config) { x.b = "another.example.org" },
		func(x *config) { x.socks = x.listen },
		func(x *config) { x.socks = "10.0.0.2:1080" },
		func(x *config) { x.client = "1.1.1.1"; x.listen = "0.0.0.0:18082" },
		func(x *config) { x.device = "tun0" },
	} {
		x := baseConfig()
		change(&x)
		if _, err := x.build(); err == nil {
			t.Fatal("unsafe config")
		}
	}
	c := fixture(t)
	c.exclude = []string{"example.com"}
	for _, h := range []string{"a.example.com", "example.com", "site.internal", "local.lan", "1.1.1.1", c.controls[0]} {
		if !c.excluded(h) {
			t.Fatal(h)
		}
	}
	if c.excluded("notexample.com") {
		t.Fatal("suffix boundary")
	}
	c.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{ip, netip.MustParseAddr("127.0.0.1")}, nil
	}
	if c.resolve(t.Context(), "example.com") != nil {
		t.Fatal("mixed DNS")
	}
}
func TestNoSwitch(t *testing.T) {
	for _, reason := range []string{"internet", "mixed", "dns", "slow", "backup"} {
		t.Run(reason, func(t *testing.T) {
			c := fixture(t)
			ips := []netip.Addr{ip}
			if reason == "mixed" {
				ips = append(ips, netip.MustParseAddr("8.8.8.8"))
			}
			c.lookup = func(_ context.Context, _ string, h string) ([]netip.Addr, error) {
				if reason == "dns" && h == "example.com." {
					return nil, errors.New("changed")
				}
				return append([]netip.Addr{}, ips...), nil
			}
			type directConn struct{ net.Conn }
			c.direct = func(a netip.Addr) gate.Dial {
				return func(context.Context) (net.Conn, error) {
					if a != ip {
						return nil, errors.New("other")
					}

					left, right := net.Pipe()
					right.Close()
					return directConn{left}, nil
				}
			}
			c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
				if h != "example.com" {
					return reason != "internet", gate.Inconclusive
				}
				conn, err := d(ctx)
				if err == nil {
					conn.Close()
					if reason != "slow" {
						return false, gate.ConnectTimeout
					}
				}
				return reason != "backup", gate.Inconclusive
			}
			r, _ := c.target("example.com", ips, ip)
			for range 2 {
				conn, err := r.Open(t.Context())
				if err != nil {
					t.Fatal("expected direct", err)
				}
				conn.Close()
				if _, ok := conn.(directConn); !ok {
					t.Fatal("wrong path")
				}
			}
			c.stats.Lock()
			n := c.stats.total
			c.stats.Unlock()
			if (reason == "dns" && n.DNSVeto == 0) || (reason == "internet" && n.ControlVeto == 0) || (reason == "backup" && n.BackupVeto == 0) {
				t.Fatalf("missing veto for %s: %+v", reason, n)
			}

		})
	}
}

func TestFirstConnection(t *testing.T) {
	for _, mode := range []string{"connect", "stream"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			c := fixture(t)
			var requests, probes, dials atomic.Int32
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); fmt.Fprint(w, "success") }))
			defer origin.Close()
			c.alternate = func(netip.Addr) gate.Dial {
				return func(ctx context.Context) (net.Conn, error) {
					dials.Add(1)
					return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
				}
			}
			tlsCfg := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
				if h != "example.com" {
					return true, gate.Inconclusive
				}
				conn, err := d(ctx)
				if err != nil {
					return false, gate.EarlyReset
				}
				defer conn.Close()
				cfg := tlsCfg.Clone()
				cfg.ServerName = h
				probes.Add(1)
				return tls.Client(conn, cfg).HandshakeContext(ctx) == nil, gate.Inconclusive
			}
			tr := &http.Transport{TLSClientConfig: tlsCfg, DisableKeepAlives: true}
			if mode == "connect" {
				proxy := httptest.NewServer(c)
				defer proxy.Close()
				u, _ := url.Parse(proxy.URL)
				tr.Proxy = http.ProxyURL(u)
			} else {
				tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
					a, b := net.Pipe()
					go c.stream(b, netip.AddrPortFrom(ip, 443))
					return a, nil
				}
			}
			client := http.Client{Transport: tr, Timeout: 7 * time.Second}
			start := time.Now()
			for range 2 {
				res, e := client.Get("https://example.com/")
				if e != nil {
					t.Fatal(e)
				}
				body, e := io.ReadAll(res.Body)
				res.Body.Close()
				if e != nil || string(body) != "success" {
					t.Fatal("response mismatch", e)
				}
				t.Log(time.Since(start))
				start = time.Now()
			}
			if probes.Load() != 2 || requests.Load() != 2 || dials.Load() != 4 {
				t.Fatal("unexpected probe count or replay")
			}
		})
	}
}

func TestSOCKS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := baseConfig()
	cfg.socks = ln.Addr().String()
	c, err := cfg.build()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 1)
	go func() {
		peer, e := ln.Accept()
		if e != nil {
			done <- false
			return
		}
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		var data [10]byte
		if _, e = io.ReadFull(peer, data[:3]); e != nil || string(data[:3]) != "\x05\x01\x00" {
			done <- false
			return
		}
		peer.Write([]byte{5, 0})
		if _, e = io.ReadFull(peer, data[:]); e != nil || data != [10]byte{5, 1, 0, 1, 1, 1, 1, 1, 1, 187} {
			done <- false
			return
		}
		_, e = peer.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
		done <- e == nil
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, err := c.alternate(ip)(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !<-done {
		t.Fatal("wrong SOCKS target")
	}
}
func TestReset(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		peer, e := ln.Accept()
		if e != nil {
			return
		}
		defer peer.Close()
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		peer.(*net.TCPConn).SetLinger(0)
		peer.Read(make([]byte, 1))
	}()
	ok, f := checkTLS(t.Context(), "example.com", func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", ln.Addr().String())
	})
	if ok || f != gate.EarlyReset {
		t.Fatal("reset not detected", f)
	}
}

// A browser challenge belongs to the end-to-end TLS stream, not to the
// controller. The first HTTP response must not trigger a retry or a path change.
func TestBrowserChallenge(t *testing.T) {
	for _, backup := range []bool{false, true} {
		t.Run(fmt.Sprintf("backup-%t", backup), func(t *testing.T) {
			t.Parallel()
			c := fixture(t)
			c.monitor = true
			var requests atomic.Int32
			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.Header().Set("cf-mitigated", "challenge")
					w.WriteHeader(403)
					return
				}
				w.WriteHeader(200)
			}))
			defer origin.Close()
			endpoint := func(netip.Addr) gate.Dial {
				return func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", origin.Listener.Addr().String())
				}
			}
			if backup {
				c.alternate = endpoint
			} else {
				c.direct = endpoint
			}
			cfg := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
				if h != "example.com" {
					return true, gate.Inconclusive
				}
				conn, err := d(ctx)
				if err != nil {
					return false, gate.EarlyReset
				}
				defer conn.Close()
				v := cfg.Clone()
				v.ServerName = h
				return tls.Client(conn, v).HandshakeContext(ctx) == nil, gate.Inconclusive
			}
			proxy := httptest.NewServer(c)
			defer proxy.Close()
			u, _ := url.Parse(proxy.URL)
			client := http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, Proxy: http.ProxyURL(u)}, Timeout: 7 * time.Second}
			for _, expected := range []int{403, 200} {
				res, err := client.Get("https://example.com/")
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != expected {
					t.Fatal("unexpected response", res.StatusCode)
				}
			}
			want := "direct"
			if backup {
				want = "backup"
			}
			if requests.Load() != 2 || c.stats.get("example.com").Route != want {
				t.Fatal("path switched or request replayed")
			}
		})
	}
}

func TestExactConnectOnly(t *testing.T) {
	cfg := baseConfig()
	cfg.connectOnly = "a.example.org,b.example.org"
	c, err := cfg.build()
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	c.lookup = func(context.Context, string, string) ([]netip.Addr, error) { hits++; return nil, nil }
	for _, h := range []string{"example.org", "x.a.example.org", "a.example.org.evil", "b.example.org"} {
		req := httptest.NewRequest("CONNECT", h+":443", nil)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		want := 403
		if h == "b.example.org" {
			want = 502
		}
		if w.Code != want {
			t.Fatalf("status %d expected %d", w.Code, want)
		}
	}
	if hits != 1 {
		t.Fatal("unexpected lookup")
	}
	cfg.connectOnly = "a.example.org,"
	if _, e := cfg.build(); e == nil {
		t.Fatal("accepted empty item")
	}
}

func TestMixedTransport(t *testing.T) {
	for _, a := range []gate.Failure{gate.ConnectTimeout, gate.EarlyReset, gate.TLSStall, gate.MixedTransport} {
		for _, b := range []gate.Failure{gate.ConnectTimeout, gate.EarlyReset, gate.TLSStall, gate.MixedTransport} {
			want := gate.MixedTransport
			if a == b {
				want = a
			}
			if mergeFailure(a, b) != want {
				t.Fatal("hard failure lost")
			}
			for _, bad := range []gate.Failure{gate.Inconclusive, gate.MatchingCutoff} {
				if mergeFailure(mergeFailure(a, bad), b) != gate.Inconclusive || mergeFailure(bad, a) != gate.Inconclusive {
					t.Fatal("unsafe merge")
				}
			}
		}
	}
}

func TestClientScope(t *testing.T) {
	c := baseConfig()
	c.listen = "0.0.0.0:18082"
	c.client = "10.0.0.2,10.0.0.3"
	if _, e := c.build(); e == nil {
		t.Fatal("multi-client needs lease")
	}
	c.guarded = true
	if _, e := c.build(); e != nil {
		t.Fatal(e)
	}
	c.ingress = "br-lan"
	if _, e := c.clients(); e == nil {
		t.Fatal("managed pilot widened")
	}
	c.ingress = ""
	for _, bad := range []string{"10.0.0.2,10.0.0.2", "10.0.0.2,", "10.0.0.0/24", "10.0.0.2,1.1.1.1", "10.0.0.2,::1", "10.0.0.2, 10.0.0.3"} {
		c.client = bad
		if _, e := c.build(); e == nil {
			t.Fatal("invalid group accepted")
		}
	}
}

func TestDirectAccounting(t *testing.T) {
	c := fixture(t)
	for _, flags := range [][2]bool{{true, false}, {false, true}, {false, false}} {
		a, b := net.Pipe()
		conn, err := c.bypassDial(func(context.Context) (net.Conn, error) { return a, nil }, flags[0], flags[1])(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		b.Close()
		conn.Close()
	}
	n := c.stats.total
	if n.Direct != 3 || n.DirectNoName != 1 || n.DirectDNSMismatch != 1 || n.DirectExcluded != 1 || n.Backup != 0 || len(c.stats.entries) != 0 {
		t.Fatal("incorrect private aggregate")
	}
}

func TestResolverScope(t *testing.T) {
	for _, ep := range []string{"1.1.1.1:5353", "127.0.0.1:1080", "127.0.0.1:18082", "127.0.0.1:53", "localhost:5354", "127.0.0.1:15354"} {
		cfg := baseConfig()
		cfg.lookupDNS = ep
		_, err := cfg.build()
		if (err == nil) != (ep == "127.0.0.1:15354") {
			t.Fatal(ep)
		}
	}
}
