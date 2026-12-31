package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestPendingTCP(t *testing.T) {
	for _, win := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		p := pendingTCP{pin: ip}
		a, b := net.Pipe()
		p.start(ctx, func(context.Context) (net.Conn, error) { return a, nil })
		if p.take(netip.MustParseAddr("8.8.8.8")) != nil {
			t.Fatal("wrong pin")
		}
		if win {
			deadline := time.Now().Add(time.Second)
			for {
				if conn := p.take(ip); conn != nil {
					conn.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("not prepared")
				}
				time.Sleep(time.Millisecond)
			}
		}
		cancel()
		b.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := b.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatal("data or leak")
		}
		b.Close()
	}
}
