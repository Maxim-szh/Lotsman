package main

import (
	"context"
	"example.org/lotsman/gate"
	"net"
	"testing"
	"time"
)

func TestGroupScope(t *testing.T) {
	for _, extra := range []string{"127.0.0.1:1080", "0.0.0.0:1082", "127.0.0.1:1081,127.0.0.1:1081", "127.0.0.1:18082", "127.0.0.1:8081,127.0.0.1:8082,127.0.0.1:8083"} {
		cfg := baseConfig()
		cfg.extra = extra
		if _, err := cfg.build(); err == nil {
			t.Fatal(extra)
		}
	}
	cfg := baseConfig()
	cfg.extra = "127.0.0.1:8081"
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
