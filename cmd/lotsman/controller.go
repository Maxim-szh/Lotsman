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
	"example.org/lotsman/internal/resolver"
	"github.com/miekg/dns"
)

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)
type checkFunc func(context.Context, string, gate.Dial) (bool, gate.Failure)
type phaseKey struct{}
type controller struct {
	dnsUS, tcpUS, tlsUS                                                            atomic.Int64
	quality                                                                        resolver.Quality
	udpControlEOF, udpIdleEOF                                                      atomic.Uint64
	udpRefused, udpMalformed, udpPostReply                                         atomic.Uint64
	udpBindErr, udpOpenErr, udpReceiveErr, udpClientErr, udpRefreshErr, udpSendErr atomic.Uint64
	aliasAllocated, aliasRebound, aliasFull, aliasWithdrawn                        atomic.Uint64
	dynamicAliases                                                                 bool
	parentOverrides                                                                sync.Map
	ordinaryDNS                                                                    dns.Handler
	releaseStalled                                                                 bool
	serviceFile                                                                    string
	manual                                                                         map[string]bool
	exitHint                                                                       atomic.Uint32
	quicHints, quicHintErrors                                                      atomic.Uint64
	detect                                                                         bool
	applyMu                                                                        sync.Mutex
	udpUnanswered                                                                  atomic.Uint64
	udpSessions, udpSent, udpReceived, udpDrops, udpErrors                         atomic.Uint64
	quicBindings                                                                   map[netip.Addr]quicBinding
	quicFresh                                                                      map[netip.Addr]time.Time
	quicConflict                                                                   map[netip.Addr]bool
	extra                                                                          []string
	dnsMu                                                                          sync.Mutex
	flights                                                                        map[string]*dnsFlight
	sharedDNS                                                                      atomic.Uint64
	bypass                                                                         atomic.Pointer[direct.List]
	bypassError                                                                    atomic.Bool
	cutSlot                                                                        chan struct{}
	aliasReady                                                                     atomic.Pointer[aliasLease]
	quicOrigin                                                                     map[netip.Addr]netip.Addr
	dedicated                                                                      map[netip.Addr]string
	cdn                                                                            map[string]bool
	cut                                                                            bool
	pair, assets                                                                   bool
	jobs                                                                           chan related
	discovered                                                                     atomic.Uint64
	checkedRelated                                                                 atomic.Uint64
	connectOnly                                                                    map[string]bool
	checks                                                                         chan verification
	flush                                                                          chan struct{}
	routeScope                                                                     string
	persistHistory                                                                 bool
	policyFile                                                                     string
	stats                                                                          history
	monitor                                                                        bool
	transport                                                                      string
	settings                                                                       atomic.Pointer[options]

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
	if c.bypassError.Load() || direct.Protected(h) || (b != nil && b.Matches(h) && !c.allowedParent(h, *b)) || (c.connectOnly != nil && !c.connectOnly[h]) || c.current().Mode == "direct" || !netpath.Hostname(h) || slices.Contains(c.controls[:], h) {
		return true
	}
	for _, suffix := range c.exclude {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

// Exact IPv4 exclusions protect VPN and tunnel endpoints even under another name.
func (c *controller) protectedIP(ip netip.Addr) bool {
	l := c.bypass.Load()
	return l != nil && (*l)[ip.Unmap().String()]
}

func (c *controller) lookupPublic(ctx context.Context, h string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	ips, err := c.lookup(ctx, "ip4", h+".")
	if err != nil || len(ips) > 64 {
		return nil
	}
	ips = slices.Clone(ips)
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !netpath.Public(ips[i]) || c.protectedIP(ips[i]) {
			return nil
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	if len(ips) > 8 {
		return nil
	}
	return ips
}

// TLS probes carry no client data and never issue an application request.
type foregroundKey struct{}
type rotationKey struct{}
type budgetKey struct{}

func (c *controller) probeTiming(foreground bool) (time.Duration, time.Duration) {
	full := 3500 * time.Millisecond
	if !foreground || c.current().Profile != "fast" {
		return full, 0
	}
	base := c.stats.fastBase()
	if base > 300*time.Millisecond {
		return full, 0
	}
	return max(1350*time.Millisecond, 6*base), max(250*time.Millisecond, base)
}

func checkTLS(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
	budget, _ := ctx.Value(budgetKey{}).(time.Duration)
	if budget == 0 {
		budget = 3500 * time.Millisecond
	}
	return handshake(ctx, h, d, budget)
}
func handshake(parent context.Context, h string, d gate.Dial, budget time.Duration) (bool, gate.Failure) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	phases, _ := parent.Value(phaseKey{}).(*controller)
	dialAt := time.Now()
	conn, err := d(ctx)
	tcpTime := time.Since(dialAt)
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
	if err == nil && phases != nil {
		phases.tcpUS.Store(max(1, tcpTime.Microseconds()))
		phases.tlsUS.Store(max(1, time.Since(started).Microseconds()))
	}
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
		a, failure := c.compare(ctx, h, ips)
		if a.IsValid() {
			return true
		}
		// Retry only transport errors, never a certificate or policy failure.
		if failure == gate.Inconclusive || ctx.Err() != nil {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(150 * time.Millisecond):
		}
		a, _ = c.compare(ctx, h, ips)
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
	alt, probe, selected := c.backupFor(h, pin)
	var winner atomic.Pointer[netip.Addr]
	winner.Store(&pin)
	var successful atomic.Bool
	scope := keyOf(c.routeScope + "|" + key)
	direct := func(ctx context.Context) gate.Failure {
		if ctx.Value(foregroundKey{}) != nil {
			prev := c.stats.get(h)
			if prev.Healthy == scope && prev.HealthyUntil > time.Now().Unix() && prev.HealthyUntil <= time.Now().Add(retention).Unix() && prev.Cuts == 0 && prev.Confirmed == "" {
				winner.Store(&pin)
				successful.Store(false)
				return gate.Inconclusive
			}
		}
		if p := pending(ctx); p != nil && p.pin == pin && c.stats.get(h).Cuts == 0 {
			p.start(ctx, c.direct(pin))
		}
		budget, _ := c.probeTiming(ctx.Value(foregroundKey{}) != nil)
		addr, f := c.compare(context.WithValue(ctx, budgetKey{}, budget), h, ips)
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
		// A round-robin answer may omit the pinned address. Retry once,
		// never merge address sets or accept a previously unchecked IP.
		if !ok && len(current) > 0 && !c.excluded(h) && !c.protectedIP(pin) {
			bounded, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
			again := c.resolve(bounded, h)
			cancel()
			ok = subsetWithPin(ips, again, pin) && !c.excluded(h) && !c.protectedIP(pin)
			if ok {
				c.stats.Lock()
				c.stats.total.DNSRecovered++
				c.stats.Unlock()
			}
		}
		if !ok && ctx.Err() == nil {
			if flag, _ := ctx.Value(rotationKey{}).(*atomic.Bool); flag != nil && len(current) > 0 {
				flag.Store(true)
			}
			c.stats.Lock()
			c.stats.total.DNSVeto++
			c.stats.Unlock()
		}
		return ok
	}
	var restore time.Time
	saved := c.stats.get(h)
	if c.manual[h] {
		restore = time.Now().Add(retention)
	} else if saved.Confirmed == scope && saved.Expires > time.Now().Unix() && saved.Expires <= time.Now().Add(retention).Unix() {
		restore = time.Unix(saved.Expires, 0)
	}
	var validated atomic.Bool
	var restoredOwner *relay.Relay
	r, err := relay.New(relay.Target{Name: h, RestoreUntil: restore, VerifiedDirect: successful.Load,
		Suspect: func(ctx context.Context) {
			if c.pair && ctx.Value(relatedKey{}) == nil {
				c.enqueuePeer(h)
			}
		},
		Schedule: func(owner *relay.Relay, verify func(context.Context, time.Time) bool) {
			select {
			case c.checks <- verification{h, key, scope, owner, verify, pin, alt, selected}:
			default:
			}
		},
		Failed: func(owner *relay.Relay) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.cache[key] == owner {
				c.forgetLocked(h)
			}
		}, Allowed: func() bool { return !c.excluded(h) && !c.protectedIP(pin) },
		Gap: func(f gate.Failure) time.Duration {
			if _, gap := c.probeTiming(true); gap > 0 && f != gate.MatchingCutoff {
				return gap
			}
			return c.current().scale(c.stats.gap(h, f))
		},
		Result: func(f gate.Failure, b bool, d time.Duration) {
			c.stats.result(h, f, b, d)
			if successful.Load() {
				c.stats.update(h, func(e *evidence, n *counts) {
					if *winner.Load() == pin && e.Cuts == 0 && e.Confirmed == "" {
						e.Healthy = scope
						e.HealthyUntil = time.Now().Add(retention).Unix()
					}
					e.Reason = "tls_ok"
					e.Score = max(0, e.Score-15)
				})
			}
		},
		Direct: c.observePinned(h, false, c.choose(h, ips, &winner), pin),
		Alternate: func(ctx context.Context) (net.Conn, error) {
			if !same(ctx) {
				return nil, gate.ErrKeep
			}
			if !restore.IsZero() && !validated.Load() {
				if !probe(ctx) || !same(ctx) {
					return nil, gate.ErrKeep
				}
				validated.Store(true)
				c.mu.Lock()
				if owner := c.cache[key]; owner != nil && owner == restoredOwner && owner.BackupActive() && (c.stats.get(h).Confirmed == scope || c.manual[h]) {
					if dst := c.bindVerifiedLocked(h, pin); dst.IsValid() && !c.quicConflict[dst] && (len(c.extra) > 0 || c.quicOrigin[dst].IsValid()) {
						c.quicBindings[dst] = quicBinding{owner, selected}
					}
				}
				c.mu.Unlock()
			}
			return c.observe(h, true, alt)(ctx)
		},
		Probes: gate.Probes{Direct: direct, Controls: [2]func(context.Context) bool{c.control(c.controls[0]), c.control(c.controls[1])},
			Alternate: func(ctx context.Context) bool {
				if !same(ctx) {
					return false
				}
				ok := probe(ctx)
				if !ok && len(c.extra) > 0 && ctx.Value(foregroundKey{}) != nil && ctx.Err() == nil {
					// A fast rejection by every endpoint may be transient.
					// Retry once within the same round, with fresh DNS and
					// the original TLS and cooldown checks. Never replay data.
					if deadline, limited := ctx.Deadline(); limited && time.Until(deadline) > 3*time.Second {
						select {
						case <-ctx.Done():
							return false
						case <-time.After(200 * time.Millisecond):
						}
						if !same(ctx) || c.excluded(h) {
							return false
						}
						ok = probe(ctx)
					}
				}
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
	restoredOwner = r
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
		h, fields, _ := strings.Cut(k, "|")
		blocked := c.excluded(h)
		for _, raw := range strings.Split(fields, "|") {
			if ip, err := netip.ParseAddr(raw); err == nil && c.protectedIP(ip) {
				blocked = true
				break
			}
		}
		if !blocked {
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
