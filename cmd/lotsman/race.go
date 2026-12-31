package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"
)

// Race TCP establishment only. Never copy a byte of client data to a loser.
func (c *controller) dialFirst(ctx context.Context, ips []netip.Addr, delay time.Duration) (net.Conn, error) {
	return c.dialHost(ctx, "", ips, delay)
}
func (c *controller) dialHost(ctx context.Context, h string, ips []netip.Addr, delay time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	out := make(chan result)
	started, inflight := 0, 0
	start := func() {
		ip := ips[started]
		started++
		inflight++
		go func() {
			conn, err := c.direct(ip)(ctx)
			if ctx.Err() == nil {
				if err == nil && conn != nil {
					c.quality.Note(h, ip, true)
				} else if e, ok := err.(net.Error); ok && e.Timeout() {
					c.quality.Note(h, ip, false)
				}
			}
			select {
			case out <- result{conn, err}:
			case <-ctx.Done():
				if conn != nil {
					conn.Close()
				}
			}
		}()
	}
	var last error = net.ErrClosed
	for inflight > 0 || started < len(ips) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if inflight == 0 {
			start()
		}
		var tick <-chan time.Time
		if inflight < 2 && started < len(ips) {
			tick = time.After(delay)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick:
			start()
		case r := <-out:
			inflight--
			if r.err == nil && r.conn != nil && ctx.Err() == nil {
				return r.conn, nil
			}
			if r.conn != nil {
				r.conn.Close()
			}
			if r.err != nil {
				last = r.err
			}
			if started < len(ips) && ctx.Err() == nil {
				start()
			}
		}
	}
	return nil, last
}

// Coalesce only overlapping lookups. Each subsequent verification round
// must see fresh DNS. Cancellation of one waiter must not cancel the others.
type dnsFlight struct {
	done chan struct{}
	ips  []netip.Addr
}

func (c *controller) resolve(ctx context.Context, h string) []netip.Addr {
	if ctx.Err() != nil {
		return nil
	}
	c.dnsMu.Lock()
	if c.flights == nil {
		c.flights = make(map[string]*dnsFlight)
	}
	f := c.flights[h]
	if f == nil {
		if len(c.flights) >= 64 {
			c.dnsMu.Unlock()
			return nil
		}
		f = &dnsFlight{done: make(chan struct{})}
		c.flights[h] = f
		go func() {
			started := time.Now()
			f.ips = c.lookupPublic(context.WithoutCancel(ctx), h)
			if len(f.ips) > 0 {
				c.dnsUS.Store(max(1, time.Since(started).Microseconds()))
			}
			c.noteDNS(h, f.ips)
			c.dnsMu.Lock()
			delete(c.flights, h)
			close(f.done)
			c.dnsMu.Unlock()
		}()
	} else {
		c.sharedDNS.Add(1)
	}
	c.dnsMu.Unlock()
	select {
	case <-ctx.Done():
		return nil
	case <-f.done:
		if ctx.Err() != nil {
			return nil
		}
		return slices.Clone(f.ips)
	}
}
