package main

import (
	"context"
	"example.org/lotsman/gate"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReleaseStalled(t *testing.T) {
	for _, resume := range []bool{false, true} {
		a, b := net.Pipe()
		notified := make(chan struct{})
		o := observed{Conn: a, idle: 10 * time.Millisecond, received: 16000, note: func(int64, error) { close(notified) }, ready: func() bool { return true }}
		a.SetReadDeadline(time.Now().Add(2 * time.Second))
		if resume {
			go func() { <-notified; b.Write([]byte("X")) }()
		}
		n, err := o.Read(make([]byte, 1))
		if resume {
			if n != 1 || err != nil {
				t.Fatal("interrupted progress")
			}
			time.Sleep(300 * time.Millisecond)
			a.SetReadDeadline(time.Now().Add(time.Second))
			go b.Write([]byte("Y"))
			if _, err := a.Read(make([]byte, 1)); err != nil {
				t.Fatal("late closure")
			}
		} else if err == nil || isTimeout(err) {
			t.Fatal("stalled read was not released")
		}
		a.Close()
		b.Close()
	}
}
func isTimeout(err error) bool { n, ok := err.(net.Error); return ok && n.Timeout() }
func TestRestoredUDPBinding(t *testing.T) {
	c := fixture(t)
	h := "www.example.org"
	if err := c.configureQUIC(config{guarded: true, client: "10.0.0.2", quic: h + "=" + ip.String()}); err != nil {
		t.Fatal(err)
	}
	c.extra = []string{"127.0.0.1:1085"}
	c.alternate = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	}
	k := h + "|" + ip.String() + "|" + ip.String()
	now := time.Now().Unix()
	c.stats.update(h, func(e *evidence, n *counts) {
		e.Confirmed = keyOf(c.routeScope + "|" + k)
		e.Expires = now + 3600
		e.Cuts = 2
		e.CutTime = now
		e.Reason = "body_cutoff"
	})
	r, err := c.target(h, []netip.Addr{ip}, ip)
	if err != nil {
		t.Fatal(err)
	}
	if !c.canRetry(h, ip, now) || c.canRetry(h, ip, now+1) || c.canRetry(h, netip.MustParseAddr("8.8.8.8"), now) {
		t.Fatal("retry scope")
	}
	c.noteDNS(h, []netip.Addr{ip})
	if len(c.quicSet()) != 0 {
		t.Fatal("premature UDP")
	}
	conn, err := r.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(c.quicSet()) != 1 {
		t.Fatal("missing restored UDP binding")
	}
	c.noteDestination("other.example.org", ip)
	if len(c.quicSet()) != 0 {
		t.Fatal("shared address")
	}
}
