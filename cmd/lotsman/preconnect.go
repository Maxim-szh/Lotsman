package main

import (
	"context"
	"example.org/lotsman/gate"
	"net"
	"net/netip"
	"time"
)

type pendingKey struct{}
type pendingTCP struct {
	pin     netip.Addr
	ready   chan net.Conn
	started bool
}

// Only the first foreground comparison may prepare a socket. The client
// stream remains untouched until the destination wins and policy allows it.
func (p *pendingTCP) start(ctx context.Context, dial gate.Dial) {
	if p == nil || p.started {
		return
	}
	p.started = true
	p.ready = make(chan net.Conn)
	go func() {
		defer close(p.ready)
		child, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		conn, err := dial(child)
		if conn == nil {
			return
		}
		if err == nil {
			select {
			case p.ready <- conn:
				return
			case <-child.Done():
			}
		}
		conn.Close()
	}()
}
func pending(ctx context.Context) *pendingTCP {
	p, _ := ctx.Value(pendingKey{}).(*pendingTCP)
	return p
}
func (p *pendingTCP) take(ip netip.Addr) net.Conn {
	if p == nil || p.pin != ip || p.ready == nil {
		return nil
	}
	select {
	case conn := <-p.ready:
		return conn
	default:
		return nil
	}
}
