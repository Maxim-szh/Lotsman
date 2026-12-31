package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

func TestHTTPSViaCONNECT(t *testing.T) {
	var posts, direct, alternate, rounds atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 32))
		if r.TLS == nil || r.Method != "POST" || string(b) != "one" {
			w.WriteHeader(400)
			return
		}
		posts.Add(1)
		w.WriteHeader(204)
	}))
	defer server.Close()
	yes := func(context.Context) bool { return true }
	cfg := Target{Name: "example.com", Allowed: func() bool { return true },
		Direct: func(context.Context) (net.Conn, error) { direct.Add(1); return nil, gate.ErrKeep },
		Alternate: func(ctx context.Context) (net.Conn, error) {
			alternate.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		},
		Probes: gate.Probes{Direct: func(context.Context) gate.Failure { rounds.Add(1); return gate.EarlyReset }, Alternate: yes, Controls: [2]func(context.Context) bool{yes, yes}}}
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(app)
	defer proxy.Close()
	endpoint, _ := url.Parse(proxy.URL)
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(endpoint)
	tr.DisableKeepAlives = true
	c := http.Client{Transport: tr, Timeout: 7 * time.Second}
	defer tr.CloseIdleConnections()
	results := make(chan bool, 4)
	for range 4 {
		go func() {
			res, err := c.Post("https://example.com/", "text/plain", strings.NewReader("one"))
			if err != nil {
				t.Log(err)
				results <- false
				return
			}
			res.Body.Close()
			results <- res.StatusCode == 204
		}()
	}
	for range 4 {
		if !<-results {
			t.Error("request failed")
		}
	}
	if posts.Load() != 4 || direct.Load() != 0 || alternate.Load() != 4 || rounds.Load() != 2 {
		t.Fatalf("posts=%d direct=%d tunnels=%d probes=%d", posts.Load(), direct.Load(), alternate.Load(), rounds.Load())
	}
	for _, h := range []string{"example.com:80", "othersite.test:443", "127.0.0.1:443"} {
		response := httptest.NewRecorder()
		app.ServeHTTP(response, httptest.NewRequest("CONNECT", h, nil))
		if response.Code != 403 {
			t.Fatalf("unexpected status %d", response.Code)
		}
	}
}
func TestDirectWhenHealthy(t *testing.T) {
	for _, failure := range []gate.Failure{gate.Inconclusive, gate.EarlyReset} {
		var calls atomic.Int32
		check := func(context.Context) bool { return false }
		cfg := Target{Name: "site.test", Allowed: func() bool { return true },
			Direct:    func(context.Context) (net.Conn, error) { calls.Add(1); a, b := net.Pipe(); b.Close(); return a, nil },
			Alternate: func(context.Context) (net.Conn, error) { t.Fatal("unexpected fallback"); return nil, gate.ErrKeep },
			Probes:    gate.Probes{Direct: func(context.Context) gate.Failure { return failure }, Alternate: check, Controls: [2]func(context.Context) bool{check, check}}}
		app, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := app.Open(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if calls.Load() != 1 {
			t.Fatal("direct path lost")
		}
	}
}

func TestFailedTunnelIsNotAcknowledged(t *testing.T) {
	var count atomic.Int32
	yes := func(context.Context) bool { return true }
	cfg := Target{Name: "example.com", Allowed: func() bool { return true },
		Direct:    func(context.Context) (net.Conn, error) { count.Add(100); return nil, gate.ErrKeep },
		Alternate: func(context.Context) (net.Conn, error) { count.Add(1); return nil, gate.ErrKeep },
		Probes:    gate.Probes{Direct: func(context.Context) gate.Failure { return gate.EarlyReset }, Alternate: yes, Controls: [2]func(context.Context) bool{yes, yes}}}
	app, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(app)
	defer srv.Close()
	conn, e := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, e = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	response, e := io.ReadAll(io.LimitReader(conn, 2048))
	if e != nil || !strings.HasPrefix(string(response), "HTTP/1.1 502") || count.Load() != 1 || app.gate.Active(cfg.Name) {
		t.Fatal("failed exit acknowledged or retained")
	}
}

func TestReserveCooldown(t *testing.T) {
	r := &Relay{target: Target{Name: "test", Allowed: func() bool { return true }}, gate: gate.New("test", func() bool { return true })}
	now := time.Now()
	for _, s := range []int{2, 4, 8, 16, 32, 32} {
		r.outcome(false, now)
		if r.retryAfter.Sub(now) != time.Duration(s)*time.Second || r.decide(t.Context()) != gate.ErrKeep {
			t.Fatal("unbounded retry or unexpected fallback")
		}
		r.outcome(true, now)
		if r.failures == 0 {
			t.Fatal("stale success cleared cooldown")
		}
		now = r.retryAfter
	}
	r.outcome(true, now)
	if !r.retryAfter.IsZero() || r.failures != 0 {
		t.Fatal("did not recover")
	}
}

func TestVerifiedWindow(t *testing.T) {
	yes := func(context.Context) bool { return true }
	dial := func(context.Context) (net.Conn, error) { return nil, gate.ErrKeep }
	probes := 0
	r, err := New(Target{Name: "example.org", Allowed: func() bool { return true }, VerifiedDirect: func() bool { return true }, Direct: dial, Alternate: dial, Probes: gate.Probes{Direct: func(context.Context) gate.Failure { probes++; return gate.Inconclusive }, Controls: [2]func(context.Context) bool{yes, yes}, Alternate: yes}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := r.Prepare(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if probes != 1 || time.Until(r.directUntil) < 25*time.Second {
		t.Fatal("missed fast path")
	}
	if _, err = r.Open(t.Context()); err == nil {
		t.Fatal("expected dial failure")
	}
	if err = r.Prepare(t.Context()); err != nil || probes != 2 {
		t.Fatal("stale direct hint")
	}
}

func BenchmarkVerifiedDecision(b *testing.B) {
	yes := func(context.Context) bool { return true }
	dial := func(context.Context) (net.Conn, error) { return nil, gate.ErrKeep }
	r, err := New(Target{Name: "example.org", Allowed: func() bool { return true }, VerifiedDirect: func() bool { return true }, Direct: dial, Alternate: dial, Probes: gate.Probes{Direct: func(context.Context) gate.Failure { return gate.Inconclusive }, Controls: [2]func(context.Context) bool{yes, yes}, Alternate: yes}})
	if err != nil {
		b.Fatal(err)
	}
	ctx := b.Context()
	if err = r.Prepare(ctx); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := r.Prepare(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
