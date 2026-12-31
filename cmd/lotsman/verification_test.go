package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

type interruptedBody struct{ *strings.Reader }

func (r interruptedBody) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if err == io.EOF {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func TestPublicFragment(t *testing.T) {
	doc := strings.Repeat("a", 65536) + "</html>"
	sample := func(data string, full, interrupt bool, kind string) (fragment, bool) {
		var reader io.Reader = strings.NewReader(data)
		if interrupt {
			reader = interruptedBody{strings.NewReader(data)}
		}
		return sampleBody(&http.Response{StatusCode: 200, ContentLength: int64(len(doc)), Header: http.Header{"Content-Type": {kind}}, Body: io.NopCloser(reader)}, full)
	}
	f, ok := sample(doc[:16384], false, true, "text/html")
	b, complete := sample(doc, true, false, "text/html")
	if !ok || !complete || b.prefix != f.prefix || b.received <= f.received {
		t.Fatal("missed matching truncation")
	}
	for _, v := range []struct {
		data            string
		full, interrupt bool
		kind            string
	}{
		{doc[:16384], false, false, "text/html"}, {doc[:16384], true, true, "text/html"}, {doc[:8000], false, true, "text/html"},
		{doc[:16384] + "</html>", false, true, "text/html"}, {doc[:16384], false, true, "application/json"},
	} {
		if _, ok := sample(v.data, v.full, v.interrupt, v.kind); ok {
			t.Fatal("weak evidence accepted")
		}
	}
}

func TestStallSignal(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	signal := make(chan int64, 2)
	o := observed{Conn: left, idle: 10 * time.Millisecond, received: 16384, note: func(n int64, _ error) { signal <- n }}
	done := make(chan struct{})
	go func() { o.Read(make([]byte, 1)); close(done) }()
	select {
	case n := <-signal:
		if n != 16384 {
			t.Fatal(n)
		}
	case <-time.After(time.Second):
		t.Fatal("no stall signal")
	}
	right.Close()
	<-done
	if len(signal) > 0 {
		t.Fatal("duplicate signal")
	}
	if recentCut(time.Now().Unix() - 130) {
		t.Fatal("stale")
	}
}

func TestExplicitCDN(t *testing.T) {
	cfg := baseConfig()
	cfg.cdn = "cdn.example.net"
	if _, err := cfg.build(); err == nil {
		t.Fatal("unexpected CDN access")
	}
	cfg.assets = true
	c, err := cfg.build()
	if err != nil {
		t.Fatal(err)
	}
	c.jobs = make(chan related, 8)
	c.dependencies("example.org", strings.NewReader(`<script src="https://cdn.example.net/a.js"></script><script src="https://unlisted.example.net/b.js"></script>`))
	if len(c.jobs) != 1 || (<-c.jobs).host != "cdn.example.net" {
		t.Fatal("scope")
	}
	cfg.exclude = "example.net"
	if _, err := cfg.build(); err == nil {
		t.Fatal("overrode exclusion")
	}
}
func TestDedicatedOnly(t *testing.T) {
	c := fixture(t)
	cfg := config{quic: "example.com=" + ip.String()}
	if c.configureQUIC(cfg) == nil {
		t.Fatal("enabled outside guarded TPROXY")
	}
	cfg.guarded = true
	cfg.client = "192.168.1.2"
	if err := c.configureQUIC(cfg); err != nil {
		t.Fatal(err)
	}
	if len(c.quicSet()) != 0 {
		t.Fatal("no confirmation")
	}
	h := "example.com"
	k := h + "|" + ip.String() + "|" + ip.String()
	c.stats.update(h, func(e *evidence, _ *counts) {
		e.Confirmed = keyOf(c.routeScope + "|" + k)
		e.Expires = time.Now().Add(time.Hour).Unix()
	})
	if _, err := c.target(h, []netip.Addr{ip}, ip); err != nil {
		t.Fatal(err)
	}
	if len(c.quicSet()) != 0 {
		t.Fatal("old decision without fresh DNS")
	}
	c.noteDNS(h, []netip.Addr{ip})
	if len(c.quicSet()) != 1 {
		t.Fatal("eligible address missing")
	}
	c.noteDNS(h, nil)
	if len(c.quicSet()) != 0 {
		t.Fatal("withdrawn DNS")
	}
	c.noteDNS(h, []netip.Addr{ip})
	c.noteDestination("other.example.net", ip)
	if len(c.quicSet()) != 0 {
		t.Fatal("other SNI")
	}
	delete(c.quicConflict, ip)
	if _, err := c.target("another.example.com", []netip.Addr{ip}, ip); err != nil {
		t.Fatal(err)
	}
	if len(c.quicSet()) != 0 {
		t.Fatal("shared address")
	}
	cfg.quic = "example.com=127.0.0.1"
	if c.configureQUIC(cfg) == nil {
		t.Fatal("allowed local")
	}
}

func TestCutChecksNeedEvidence(t *testing.T) {
	c := fixture(t)
	c.cut = true
	c.direct = func(netip.Addr) gate.Dial { t.Fatal("unexpected dial"); return nil }
	if c.verifyCut(context.Background(), "example.com", []netip.Addr{ip}, c.alternate(ip)) {
		t.Fatal("no evidence")
	}
}

func TestUDPExitOwnership(t *testing.T) {
	c := fixture(t)
	h := "example.com"
	if err := c.configureQUIC(config{guarded: true, client: "10.0.0.2", quic: h + "=" + ip.String()}); err != nil {
		t.Fatal(err)
	}
	k := h + "|" + ip.String() + "|" + ip.String()
	c.stats.update(h, func(e *evidence, _ *counts) {
		e.Confirmed = keyOf(c.routeScope + "|" + k)
		e.Expires = time.Now().Add(time.Hour).Unix()
	})
	r, err := c.target(h, []netip.Addr{ip}, ip)
	if err != nil {
		t.Fatal(err)
	}
	c.noteDNS(h, []netip.Addr{ip})
	c.extra = []string{"127.0.0.1:1085"}
	if _, ok := c.udpEndpoint(ip, ""); ok {
		t.Fatal("unconfirmed pool")
	}
	idx := 1
	c.quicBindings[ip] = quicBinding{r, func() int { return idx }}
	if ep, ok := c.udpEndpoint(ip, ""); !ok || ep != c.extra[0] {
		t.Fatal("wrong endpoint")
	}
	idx = len(c.extra) + 1
	if len(c.quicSet()) != 0 {
		t.Fatal("missing exit still intercepted")
	}
	idx = -1
	if _, ok := c.udpEndpoint(ip, ""); ok {
		t.Fatal("cooldown ignored")
	}
	idx = 0
	if ep, ok := c.udpEndpoint(ip, "primary"); !ok || ep != "primary" {
		t.Fatal("wrong primary")
	}
	c.invalidate(h)
	if _, ok := c.udpEndpoint(ip, ""); ok {
		t.Fatal("revoked route reused")
	}
}

func TestRotatingDestination(t *testing.T) {
	for _, recoverIP := range []bool{false, true} {
		c := fixture(t)
		other := netip.MustParseAddr("8.8.8.8")
		calls := 0
		c.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
			calls++
			if calls == 2 && recoverIP {
				return []netip.Addr{ip}, nil
			}
			return []netip.Addr{other}, nil
		}
		got := c.resolveDestination(t.Context(), "example.com", ip)
		if calls != 2 || (len(got) == 1 && got[0] == ip) != recoverIP || !recoverIP && len(got) != 0 {
			t.Fatal("unverified destination or missed rotation")
		}
		if c.resolveDestination(t.Context(), "bank.example.com", ip) != nil || calls != 2 {
			t.Fatal("protected host probed")
		}
	}
}

func TestFirstIdleNeedsIndependentProof(t *testing.T) {
	c := fixture(t)
	c.cut = true
	c.cutSlot = make(chan struct{}, 1)
	c.jobs = make(chan related, 1)
	h := "example.com"
	c.stats.update(h, func(e *evidence, n *counts) { e.Cuts = 1; e.CutTime = time.Now().Unix(); e.LastKB = 20 })
	c.queueCut(h, ip)
	if len(c.jobs) != 1 {
		t.Fatal("first stall not queued")
	}
	if c.confirmIdle(t.Context(), h, ip, c.stats.get(h)) || c.stats.get(h).Cuts != 1 || c.stats.total.BodyUnconfirmed != 1 {
		t.Fatal("failed connection confused with truncated page")
	}
}

func TestChunkedCut(t *testing.T) {
	doc := strings.Repeat("x", 36000) + "</html>"
	sample := func(s string, full, interrupt bool) (fragment, bool) {
		var body io.Reader = strings.NewReader(s)
		if interrupt {
			body = interruptedBody{strings.NewReader(s)}
		}
		return sampleBody(&http.Response{StatusCode: 200, ContentLength: -1, TransferEncoding: []string{"chunked"}, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(body)}, full)
	}
	a, ok := sample(doc[:23000], false, true)
	b, whole := sample(doc, true, false)
	if !ok || !whole || !completeMatch(a, b) {
		t.Fatal("valid comparison rejected")
	}
	if _, ok := sample(doc[:23000], false, false); ok {
		t.Fatal("clean partial response")
	}
	if _, ok := sample(doc, true, true); ok {
		t.Fatal("missing terminator")
	}
	if _, ok := sample(doc[:23000], true, false); ok {
		t.Fatal("incomplete document")
	}
	b.received = a.received + 1024
	if completeMatch(a, b) {
		t.Fatal("insufficient difference")
	}
	b.received = 36000
	b.prefix[0] ^= 1
	if completeMatch(a, b) {
		t.Fatal("different page")
	}
}

func TestRecheckRotatedSet(t *testing.T) {
	t.Run("transparent", func(t *testing.T) { checkRotatedSet(t, false) })
	t.Run("connect-new-address", func(t *testing.T) { checkRotatedSet(t, true) })
}
func checkRotatedSet(t *testing.T, connect bool) {
	c := fixture(t)
	h := "example.com"
	other := netip.MustParseAddr("8.8.8.8")
	c.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		if connect {
			return []netip.Addr{other}, nil
		}
		return []netip.Addr{ip, other}, nil
	}
	c.direct = func(dest netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) {
			if dest == ip {
				return nil, io.EOF
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}
	}
	c.check = func(ctx context.Context, name string, d gate.Dial) (bool, gate.Failure) {
		if name != h {
			return true, gate.Inconclusive
		}
		conn, err := d(ctx)
		if err != nil {
			return false, gate.TLSStall
		}
		conn.Close()
		return true, gate.Inconclusive
	}
	ips := []netip.Addr{ip}
	r, err := c.target(h, ips, ip)
	if err != nil {
		t.Fatal(err)
	}
	var conn net.Conn
	if connect {
		conn, err = c.openConnect(t.Context(), h, ips, r)
	} else {
		conn, err = c.openPinned(t.Context(), h, ip, ips, r)
	}
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if c.stats.total.DNSRechecks != 1 || c.stats.total.Backup != 0 {
		t.Fatal("new working direct address was missed")
	}
}
