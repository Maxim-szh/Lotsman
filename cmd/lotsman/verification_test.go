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
