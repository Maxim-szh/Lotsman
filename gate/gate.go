// Package gate implements the isolated connection-selection experiment.
// The caller supplies policy-checked probes and an exact-host tunnel dialer.
// No packet interception, payload inspection or retry of application writes.
package gate

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

const Lifetime = 5 * time.Minute

type Failure uint8

const (
	Inconclusive Failure = iota
	EarlyReset
	MatchingCutoff
	ConnectTimeout // TCP establishment only, never slow HTTP or TLS
)

type Probes struct {
	// Direct must check all current public addresses. Its result represents
	// a consistent hard failure, never an HTTP status or a slow connection.
	Direct    func(context.Context) Failure
	Alternate func(context.Context) bool
	Controls  [2]func(context.Context) bool
}
type Dial func(context.Context) (net.Conn, error)

// Gate is bound to one exact hostname, one policy and one checked dependency.
// A new policy, changed parent or different name requires a new gate.
type Gate struct {
	name       string
	allowed    func() bool
	now        func() time.Time
	mu         sync.Mutex
	generation uint64
	running    bool
	until      time.Time
}

func New(name string, allowed func() bool) *Gate {
	return &Gate{name: name, allowed: allowed, now: time.Now}
}
func (g *Gate) eligible(h string) bool {
	return h != "" && h == g.name && g.allowed != nil && g.allowed()
}
func (g *Gate) Active(h string) bool {
	if !g.eligible(h) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now().Before(g.until)
}
func (g *Gate) Revoke() { g.mu.Lock(); g.generation++; g.until = time.Time{}; g.mu.Unlock() }

func round(parent context.Context, p Probes) Failure {
	if p.Direct == nil || p.Alternate == nil || p.Controls[0] == nil || p.Controls[1] == nil {
		return Inconclusive
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	direct := make(chan Failure, 1)
	checks := make(chan bool, 3)
	go func() { direct <- p.Direct(ctx) }()
	for _, fn := range []func(context.Context) bool{p.Controls[0], p.Controls[1], p.Alternate} {
		go func() { checks <- fn(ctx) }()
	}
	var cause Failure
	for range 4 {
		select {
		case <-ctx.Done():
			return Inconclusive
		case f := <-direct:
			if f != EarlyReset && f != MatchingCutoff && f != ConnectTimeout {
				return Inconclusive
			}
			cause = f
		case ok := <-checks:
			if !ok {
				return Inconclusive
			}
		}
	}
	if ctx.Err() != nil {
		return Inconclusive
	}
	return cause
}

func (g *Gate) Confirm(ctx context.Context, h string, p Probes) bool {
	return g.confirm(ctx, h, p, 2*time.Second)
}
func (g *Gate) confirm(ctx context.Context, h string, p Probes, gap time.Duration) bool {
	if !g.eligible(h) {
		return false
	}
	g.mu.Lock()
	if g.running || g.now().Before(g.until) {
		g.mu.Unlock()
		return false
	}
	version := g.generation
	g.running = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.running = false; g.mu.Unlock() }()
	first := round(ctx, p)
	if first == Inconclusive {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(gap):
	}
	if !g.eligible(h) || round(ctx, p) != first || !g.eligible(h) || ctx.Err() != nil {
		return false
	}
	g.mu.Lock()
	if version != g.generation {
		g.mu.Unlock()
		return false
	}
	g.until = g.now().Add(Lifetime)
	g.mu.Unlock()
	return true
}

// Pending holds only a newly dialed upstream, before it is handed to a client.
// Take irrevocably hands ownership to the normal relay. A switch racing Take
// must discard its own replacement, never close the established client stream.
type Pending struct {
	mu      sync.Mutex
	host    string
	direct  net.Conn
	started time.Time
}

func Hold(host string, c net.Conn) *Pending {
	return &Pending{host: host, direct: c, started: time.Now()}
}
func (p *Pending) Take() net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.direct
	p.direct = nil
	return c
}

var ErrKeep = errors.New("keep original connection")

func (g *Gate) Replace(ctx context.Context, p *Pending, tunnel Dial) (net.Conn, error) {
	if p == nil || tunnel == nil || !g.Active(p.host) || time.Since(p.started) < 3*time.Second {
		return nil, ErrKeep
	}
	p.mu.Lock()
	pending := p.direct != nil
	p.mu.Unlock()
	if !pending {
		return nil, ErrKeep
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	next, err := tunnel(ctx)
	if err != nil || next == nil {
		if next != nil {
			next.Close()
		}
		return nil, ErrKeep
	}
	p.mu.Lock()
	if ctx.Err() != nil || p.direct == nil || !g.Active(p.host) {
		p.mu.Unlock()
		next.Close()
		return nil, ErrKeep
	}
	old := p.direct
	p.direct = nil
	p.mu.Unlock()
	old.Close()
	return next, nil
}
