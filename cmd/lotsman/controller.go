package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/direct"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
)

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)
type checkFunc func(context.Context, string, gate.Dial) (bool, gate.Failure)
type controller struct {
	udpSessions, udpSent, udpReceived, udpDrops, udpErrors atomic.Uint64
	quicFresh                                              map[netip.Addr]time.Time
	quicConflict                                           map[netip.Addr]bool
	extra                                                  []string
	dnsMu                                                  sync.Mutex
	flights                                                map[string]*dnsFlight
	sharedDNS                                              atomic.Uint64
	bypass                                                 atomic.Pointer[direct.List]
	bypassError                                            atomic.Bool
	cutSlot                                                chan struct{}
	dedicated                                              map[netip.Addr]string
	cdn                                                    map[string]bool
	cut                                                    bool
	pair, assets                                           bool
	jobs                                                   chan related
	discovered                                             atomic.Uint64
	checkedRelated                                         atomic.Uint64
	connectOnly                                            map[string]bool
	checks                                                 chan verification
	flush                                                  chan struct{}
	routeScope                                             string
	persistHistory                                         bool
	policyFile                                             string
	stats                                                  history
	monitor                                                bool
	transport                                              string
	settings                                               atomic.Pointer[options]

	controls          [2]string
	exclude           []string
	lookup            lookupFunc
	direct, alternate func(netip.Addr) gate.Dial
	check             checkFunc
	mu                sync.Mutex
	cache             map[string]*relay.Relay
	queue             []string
}

func (c *controller) excluded(h string) bool {
	b := c.bypass.Load()
	if c.bypassError.Load() || direct.Protected(h) || (b != nil && b.Matches(h)) || (c.connectOnly != nil && !c.connectOnly[h]) || c.current().Mode == "direct" || !netpath.Hostname(h) || slices.Contains(c.controls[:], h) {
		return true
	}
	for _, suffix := range c.exclude {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func (c *controller) lookupPublic(ctx context.Context, h string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	ips, err := c.lookup(ctx, "ip4", h+".")
	if err != nil || len(ips) > 8 {
		return nil
	}
	ips = slices.Clone(ips)
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !netpath.Public(ips[i]) {
			return nil
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips)
}

// TLS probes carry no client data and never issue an application request.
func checkTLS(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
	return handshake(ctx, h, d, 3500*time.Millisecond)
}
func handshake(parent context.Context, h string, d gate.Dial, budget time.Duration) (bool, gate.Failure) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	conn, err := d(ctx)
	if err != nil {
		var ne net.Error
		if ctx.Err() == nil && errors.As(err, &ne) && ne.Timeout() {
			return false, gate.ConnectTimeout
		}
		if errors.Is(err, syscall.ECONNRESET) {
			return false, gate.EarlyReset
		}
		return false, gate.Inconclusive
	}
	defer conn.Close()
	// A long TCP dial must not starve the handshake of its own budget.
	started := time.Now()
	err = tls.Client(conn, &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}).HandshakeContext(ctx)
	if errors.Is(err, syscall.ECONNRESET) {
		return false, gate.EarlyReset
	}
	if parent.Err() == nil && errors.Is(err, context.DeadlineExceeded) && time.Since(started) >= budget*3/4 {
		return false, gate.TLSStall
	}
	return err == nil, gate.Inconclusive
}

func (c *controller) control(h string) func(context.Context) bool {
	return func(ctx context.Context) (passed bool) {
		defer func() {
			if !passed && ctx.Err() == nil {
				c.stats.Lock()
				c.stats.total.ControlVeto++
				c.stats.Unlock()
			}
		}()
		ips := c.resolve(ctx, h)
		if len(ips) == 0 {
			return false
		}
		a, _ := c.compare(ctx, h, ips)
		return a.IsValid()
	}
}

func (c *controller) target(h string, ips []netip.Addr, pin netip.Addr) (*relay.Relay, error) {
	// New addresses require fresh evidence. A shrinking set may reuse a live backup for the same pin.
	key := h + "|" + pin.String()
	for _, ip := range ips {
		key += "|" + ip.String()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	reuse := func() { c.stats.Lock(); c.stats.total.TargetReuse++; c.stats.Unlock() }
	if r := c.cache[key]; r != nil {
		reuse()
		return r, nil
	}
	prefix := h + "|" + pin.String() + "|"
	for k, previous := range c.cache {
		if !strings.HasPrefix(k, prefix) || !previous.BackupActive() {
			continue
		}
		available := strings.Split(strings.TrimPrefix(k, prefix), "|")
		all := true
		for _, a := range ips {
			if !slices.Contains(available, a.String()) {
				all = false
				break
			}
		}
		if all {
			reuse()
			return previous, nil
		}
	}
	c.stats.Lock()
	c.stats.total.TargetMiss++
	c.stats.Unlock()
	alt, probe := c.backupFor(h, pin)
	var winner atomic.Pointer[netip.Addr]
	winner.Store(&pin)
	var successful atomic.Bool
	direct := func(ctx context.Context) gate.Failure {
		addr, f := c.compare(ctx, h, ips)
		if addr.IsValid() && c.verifyCut(ctx, h, ips, alt) {
			successful.Store(false)
			return gate.MatchingCutoff
		}
		successful.Store(addr.IsValid())
		if addr.IsValid() {
			winner.Store(&addr)
		}
		return f
	}

	// Removing addresses does not invalidate evidence for a surviving pin.
	same := func(ctx context.Context) bool {
		current := c.resolve(ctx, h)
		ok := subsetWithPin(ips, current, pin)
		if !ok && ctx.Err() == nil {
			c.stats.Lock()
			c.stats.total.DNSVeto++
			c.stats.Unlock()
		}
		return ok
	}
	scope := keyOf(c.routeScope + "|" + key)
	var restore time.Time
	saved := c.stats.get(h)
	if len(c.extra) == 0 && saved.Confirmed == scope && saved.Expires > time.Now().Unix() && saved.Expires <= time.Now().Add(retention).Unix() {
		restore = time.Unix(saved.Expires, 0)
	}
	r, err := relay.New(relay.Target{Name: h, RestoreUntil: restore,
		Suspect: func(ctx context.Context) {
			if c.pair && ctx.Value(relatedKey{}) == nil {
				c.enqueuePeer(h)
			}
		},
		Schedule: func(owner *relay.Relay, verify func(context.Context, time.Time) bool) {
			select {
			case c.checks <- verification{h, key, scope, owner, verify, pin, alt}:
			default:
			}
		},
		Failed: func(owner *relay.Relay) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.cache[key] == owner {
				c.forgetLocked(h)
			}
		}, Allowed: func() bool { return !c.excluded(h) },
		Gap: func(f gate.Failure) time.Duration { return c.current().scale(c.stats.gap(h, f)) },
		Result: func(f gate.Failure, b bool, d time.Duration) {
			c.stats.result(h, f, b, d)
			if successful.Load() {
				c.stats.update(h, func(e *evidence, n *counts) { e.Reason = "tls_ok"; e.Score = max(0, e.Score-15) })
			}
		},
		Direct: c.observe(h, false, c.choose(ips, &winner)),
		Alternate: func(ctx context.Context) (net.Conn, error) {
			if !same(ctx) {
				return nil, gate.ErrKeep
			}
			return c.observe(h, true, alt)(ctx)
		},
		Probes: gate.Probes{Direct: direct, Controls: [2]func(context.Context) bool{c.control(c.controls[0]), c.control(c.controls[1])},
			Alternate: func(ctx context.Context) bool {
				if !same(ctx) {
					return false
				}
				ok := probe(ctx)
				if !ok && ctx.Err() == nil {
					c.stats.Lock()
					c.stats.total.BackupVeto++
					c.stats.Unlock()
				}
				return ok
			}}})
	if err != nil {
		return nil, err
	}
	if len(c.queue) >= 256 {
		delete(c.cache, c.queue[0])
		c.queue = c.queue[1:]
	}
	if c.cache == nil {
		c.cache = make(map[string]*relay.Relay)
	}
	c.queue = append(c.queue, key)
	c.cache[key] = r
	return r, nil
}

// A malformed update cannot relax the previous policy. Existing streams
// are left intact, but new backup decisions require a valid policy.
func (c *controller) reloadDirect(path string) bool {
	next, err := direct.Read(path)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.bypass.Store(&next)
	}
	c.bypassError.Store(err != nil)
	keep := c.queue[:0]
	for _, k := range c.queue {
		h, _, _ := strings.Cut(k, "|")
		if !c.excluded(h) {
			keep = append(keep, k)
			continue
		}
		if r := c.cache[k]; r != nil {
			r.Revoke()
		}
		delete(c.cache, k)
		c.forgetLocked(h)
	}
	c.queue = keep
	return err == nil
}
