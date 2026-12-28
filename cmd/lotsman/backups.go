package main

import (
	"context"
	"net"
	"net/netip"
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
	mu         sync.Mutex
	exits      []exitState
	preferred  int
	recovering chan struct{}
	check      func(context.Context, gate.Dial) bool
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
		e.until = now.Add(30 * time.Second)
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
				case <-time.After(200 * time.Millisecond):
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
func (p *exitPool) dial(ctx context.Context) (net.Conn, error) {
	p.mu.Lock()
	i := p.preferred
	blocked := time.Now().Before(p.exits[i].until)
	p.mu.Unlock()
	if !blocked {
		conn, err := p.exits[i].dial(ctx)
		if err == nil {
			return conn, nil
		}
		if conn != nil {
			conn.Close()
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
	conn, err := p.exits[j].dial(ctx)
	if err != nil && ctx.Err() == nil {
		p.record(j, false, time.Now())
	}
	return conn, err
}

func (c *controller) backupFor(h string, pin netip.Addr) (gate.Dial, func(context.Context) bool) {
	alt := c.alternate(pin)
	check := func(ctx context.Context, d gate.Dial) bool { ok, _ := c.check(ctx, h, d); return ok }
	if len(c.extra) == 0 {
		return alt, func(ctx context.Context) bool { return check(ctx, alt) }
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
		p.exits = append(p.exits, exitState{dial: d})
	}
	return p.dial, p.probe
}
