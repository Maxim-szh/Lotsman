package main

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
)

// A failure for one destination must not eject the same exit for other sites.
type exitState struct {
	dial     gate.Dial
	failures int
	until    time.Time
}
type exitPool struct {
	mu            sync.Mutex
	exits         []exitState
	preferred     int
	recovering    chan struct{}
	connectBudget time.Duration
	check         func(context.Context, gate.Dial) bool
}

func (p *exitPool) record(i int, ok bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := &p.exits[i]
	if ok {
		e.failures = 0
		e.until = time.Time{}
		p.preferred = i
		return
	}
	e.failures++
	if e.failures >= 2 {
		e.until = now.Add((30 * time.Second) << min(e.failures-2, 3))
	}
}
func (p *exitPool) eligible(now time.Time) []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	var order []int
	for offset := range p.exits {
		i := (p.preferred + offset) % len(p.exits)
		if !now.Before(p.exits[i].until) {
			order = append(order, i)
		}
	}
	// Stable order keeps the preferred exit first among equally healthy paths.
	slices.SortStableFunc(order, func(i, j int) int { return p.exits[i].failures - p.exits[j].failures })
	return order
}
func (p *exitPool) probe(ctx context.Context) bool { return p.selectExit(ctx, -1) }
func (p *exitPool) selectExit(ctx context.Context, skip int) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	order := p.eligible(time.Now())
	for j, i := range order {
		if i == skip {
			order = append(order[:j], order[j+1:]...)
			break
		}
	}
	results := make(chan int, len(order))
	for rank, i := range order {
		go func() {
			if rank > 0 {
				select {
				case <-ctx.Done():
					results <- -1
					return
				case <-time.After(time.Duration(rank) * 200 * time.Millisecond):
				}
			}
			var attempted atomic.Bool
			ok := p.check(ctx, func(ctx context.Context) (net.Conn, error) {
				attempted.Store(true)
				return p.exits[i].dial(ctx)
			})
			if ok {
				results <- i
				return
			}
			if attempted.Load() && ctx.Err() == nil {
				p.record(i, false, time.Now())
			}
			results <- -1
		}()
	}
	for range order {
		select {
		case <-ctx.Done():
			return false
		case i := <-results:
			if i >= 0 && ctx.Err() == nil {
				p.record(i, true, time.Now())
				return true
			}
		}
	}
	return false
}

// Limit the entire SOCKS negotiation, including the CONNECT reply. The
// underlying TCP dial timeout only covers the connection to the local proxy.
func (p *exitPool) open(ctx context.Context, i int) (net.Conn, error) {
	budget := p.connectBudget
	if budget <= 0 {
		budget = 3 * time.Second
	}
	attempt, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	conn, err := p.exits[i].dial(attempt)
	if err == nil {
		err = attempt.Err()
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	if conn == nil {
		return nil, gate.ErrKeep
	}
	return conn, nil
}

func (p *exitPool) dial(ctx context.Context) (net.Conn, error) {
	p.mu.Lock()
	i := p.preferred
	blocked := time.Now().Before(p.exits[i].until)
	p.mu.Unlock()
	if !blocked {
		conn, err := p.open(ctx, i)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.record(i, false, time.Now())
	}
	// Only retry before any client bytes are forwarded. Concurrent callers
	// share the fallback TLS check but each opens its own connection.
	p.mu.Lock()
	wait := p.recovering
	if p.preferred != i {
		p.mu.Unlock()
	} else if wait != nil {
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	} else {
		p.recovering = make(chan struct{})
		p.mu.Unlock()
		p.selectExit(ctx, i)
		p.mu.Lock()
		close(p.recovering)
		p.recovering = nil
		p.mu.Unlock()
	}
	p.mu.Lock()
	j := p.preferred
	allowed := j != i && !time.Now().Before(p.exits[j].until)
	p.mu.Unlock()
	if !allowed || ctx.Err() != nil {
		return nil, gate.ErrKeep
	}
	conn, err := p.open(ctx, j)
	if err != nil && ctx.Err() == nil {
		p.record(j, false, time.Now())
	}
	return conn, err
}

func (c *controller) backupFor(h string, pin netip.Addr) (gate.Dial, func(context.Context) bool, func() int) {
	guard := func(d gate.Dial) gate.Dial {
		return func(ctx context.Context) (net.Conn, error) {
			if c.excluded(h) || c.protectedIP(pin) {
				return nil, net.ErrClosed
			}
			return d(ctx)
		}
	}
	alt := guard(c.alternate(pin))
	check := func(ctx context.Context, d gate.Dial) bool { ok, _ := c.check(ctx, h, d); return ok }
	if len(c.extra) == 0 {
		return alt, func(ctx context.Context) bool { return check(ctx, alt) }, func() int { return 0 }
	}
	p := &exitPool{exits: []exitState{{dial: alt}}, check: check}
	for _, endpoint := range c.extra {
		d := func(ctx context.Context) (net.Conn, error) {
			dial, err := netpath.Alternate(endpoint, "", pin)
			if err != nil {
				return nil, err
			}
			return dial(ctx)
		}
		p.exits = append(p.exits, exitState{dial: guard(d)})
	}
	if idx := c.current().Exit; idx > 0 {
		chosen := p.exits[idx-1].dial
		return chosen, func(ctx context.Context) bool { return check(ctx, chosen) }, func() int { return idx - 1 }
	}
	if c.current().Profile == "fast" {
		p.connectBudget = 1500 * time.Millisecond
	}
	// A recent winner only changes probe order. Every destination still
	// needs its own validated TLS handshake.
	p.preferred = int(c.exitHint.Load()) % len(p.exits)
	probe := func(ctx context.Context) bool {
		if !p.probe(ctx) {
			return false
		}
		p.mu.Lock()
		c.exitHint.Store(uint32(p.preferred))
		p.mu.Unlock()
		return true
	}
	return p.dial, probe, func() int {
		p.mu.Lock()
		defer p.mu.Unlock()
		if time.Now().Before(p.exits[p.preferred].until) {
			return -1
		}
		return p.preferred
	}
}
