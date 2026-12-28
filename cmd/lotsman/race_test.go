package main

import (
	"context"
	"example.org/lotsman/gate"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialRaceClosesLoser(t *testing.T) {
	c := fixture(t)
	lost, peer := net.Pipe()
	defer peer.Close()
	winner, other := net.Pipe()
	defer other.Close()
	c.direct = func(a netip.Addr) gate.Dial {
		return func(ctx context.Context) (net.Conn, error) {
			if a == ip {
				<-ctx.Done()
				return lost, nil
			}
			return winner, nil
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, e := c.dialFirst(ctx, []netip.Addr{ip, netip.MustParseAddr("8.8.8.8")}, time.Millisecond)
	if e != nil || conn != winner {
		t.Fatal(e)
	}
	conn.Close()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := peer.Read(make([]byte, 1)); e == nil {
		t.Fatal("unexpected data")
	} else if n, ok := e.(net.Error); ok && n.Timeout() {
		t.Fatal("socket leak")
	}
}
func TestSharedDNS(t *testing.T) {
	c := fixture(t)
	var calls atomic.Int32
	release := make(chan struct{})
	ready := make(chan struct{})
	c.lookup = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			close(ready)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
			}
		}
		return []netip.Addr{ip}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	res := make(chan []netip.Addr, 2)
	go func() { res <- c.resolve(ctx, "example.org") }()
	<-ready
	go func() { res <- c.resolve(t.Context(), "example.org") }()
	until := time.Now().Add(time.Second)
	for c.sharedDNS.Load() == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if len(<-res) != 0 {
		t.Fatal("cancelled caller")
	}
	close(release)
	if len(<-res) != 1 || calls.Load() != 1 {
		t.Fatal("duplicate lookup")
	}
	if len(c.resolve(t.Context(), "example.org")) != 1 || calls.Load() != 2 {
		t.Fatal("stale answer")
	}
}
