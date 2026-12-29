package main

import (
	"context"
	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestGroupScope(t *testing.T) {
	for _, extra := range []string{"127.0.0.1:1080", "0.0.0.0:1082", "127.0.0.1:1081,127.0.0.1:1081", "127.0.0.1:18082", "127.0.0.1:8081,127.0.0.1:8082,127.0.0.1:8083,127.0.0.1:8084,127.0.0.1:8085,127.0.0.1:8086"} {
		cfg := baseConfig()
		cfg.extra = extra
		if _, err := cfg.build(); err == nil {
			t.Fatal(extra)
		}
	}
	cfg := baseConfig()
	cfg.extra = "127.0.0.1:8081,127.0.0.1:8082,127.0.0.1:8083,127.0.0.1:8084,127.0.0.1:8085"
	if _, err := cfg.build(); err != nil {
		t.Fatal(err)
	}
}
func TestExitRecovery(t *testing.T) {
	good := func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	bad := func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	p := exitPool{exits: []exitState{{dial: bad}, {dial: good}}, check: func(ctx context.Context, d gate.Dial) bool {
		c, e := d(ctx)
		if e != nil {
			return false
		}
		c.Close()
		return true
	}}
	if !p.probe(t.Context()) {
		t.Fatal("second path not selected")
	}
	conn, err := p.dial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	now := time.Now()
	p.record(0, false, now)
	if len(p.eligible(now)) != 1 || len(p.eligible(now.Add(31*time.Second))) != 2 {
		t.Fatal("cooldown")
	}
}

func TestBusyIsNotFailure(t *testing.T) {
	p := exitPool{exits: []exitState{{}}, check: func(context.Context, gate.Dial) bool { return false }}
	for range 3 {
		if p.probe(t.Context()) {
			t.Fatal("skipped probe succeeded")
		}
	}
	if len(p.eligible(time.Now())) != 1 {
		t.Fatal("busy queue ejected healthy exit")
	}
}
func TestListenerConflict(t *testing.T) {
	cfg := baseConfig()
	cfg.listen = "0.0.0.0:18082"
	cfg.client = "10.0.0.2"
	if _, err := cfg.build(); err != nil {
		t.Fatal(err)
	}
	cfg.extra = "127.0.0.2:18082"
	if _, err := cfg.build(); err == nil {
		t.Fatal("recursive fallback")
	}
	cfg.extra = ""
	cfg.socks = "127.0.0.1:18082"
	if _, err := cfg.build(); err == nil {
		t.Fatal("recursive SOCKS5")
	}
}

func TestLiveRecovery(t *testing.T) {
	bad := func(context.Context) (net.Conn, error) { return nil, net.ErrClosed }
	good := func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	checked := false
	p := exitPool{exits: []exitState{{dial: bad}, {dial: good}}, check: func(ctx context.Context, d gate.Dial) bool {
		a, err := d(ctx)
		if err != nil {
			return false
		}
		a.Close()
		checked = true
		return true
	}}
	a, err := p.dial(t.Context())
	if err != nil || !checked {
		t.Fatal("no validated failover", err)
	}
	a.Close()
	p.preferred = 0
	p.check = func(context.Context, gate.Dial) bool { return false }
	if a, err = p.dial(t.Context()); err == nil || a != nil {
		t.Fatal("unverified exit")
	}
}

func TestManualExitDoesNotFallback(t *testing.T) {
	c := fixture(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c.extra = []string{l.Addr().String()}
	used := false
	c.alternate = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) {
			used = true
			return nil, net.ErrClosed
		}
	}
	c.settings.Store(&options{Profile: "balanced", Mode: "auto", Exit: 2})
	open, _, _ := c.backupFor("example.com", ip)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if a, err := open(ctx); err == nil || a != nil || used {
		t.Fatal("unapproved fallback")
	}
	c.settings.Store(&options{Profile: "balanced", Mode: "auto", Exit: 1})
	open, _, _ = c.backupFor("example.com", ip)
	if _, err := open(t.Context()); err == nil || !used {
		t.Fatal("missing primary")
	}
}

func TestStalledSOCKSReply(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// A connected listener that never replies to the SOCKS greeting.
	stalled, err := netpath.Alternate(l.Addr().String(), "", ip)
	if err != nil {
		t.Fatal(err)
	}
	checked := false
	good := func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	p := exitPool{connectBudget: 100 * time.Millisecond, exits: []exitState{{dial: stalled}, {dial: good}}, check: func(ctx context.Context, d gate.Dial) bool {
		a, e := d(ctx)
		if e != nil {
			return false
		}
		a.Close()
		checked = true
		return true
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	conn, err := p.dial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !checked || p.preferred != 1 || p.exits[0].failures != 1 {
		t.Fatal("missing verified failover")
	}
}

func TestCanceledOpenDoesNotPenalizeExit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := exitPool{exits: []exitState{{dial: func(context.Context) (net.Conn, error) { cancel(); return nil, context.Canceled }}, {}}}
	if _, err := p.dial(ctx); err != context.Canceled || p.exits[0].failures != 0 {
		t.Fatal("cancellation counted as failure")
	}
}
