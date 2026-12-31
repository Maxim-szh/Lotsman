package main

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/relay"
)

// Controllers without maintenance (e.g. isolated library users) retain the
// original five-minute decision. Neither client disconnect nor a slow disk
// stalls other domains. Only confirmed evidence can survive a restart.
const retention = 30 * 24 * time.Hour

type verification struct {
	host, key, scope string
	owner            *relay.Relay
	verify           func(context.Context, time.Time) bool
	pin              netip.Addr
	dial             gate.Dial
	selected         func() int
}

func (c *controller) verifyRoute(ctx context.Context, v verification) {
	current := func() bool { return c.cache[v.key] == v.owner && !c.excluded(v.host) }
	c.mu.Lock()
	ok := current()
	c.mu.Unlock()
	if !ok {
		return
	}
	until := time.Now().Add(retention).Truncate(time.Second)
	if !v.verify(ctx, until) {
		if ctx.Err() == nil {
			active := v.owner.BackupActive()
			c.stats.Lock()
			if active {
				c.stats.total.TemporaryOnly++
			} else {
				c.stats.total.PromotionRejected++
			}
			c.stats.Unlock()
		}
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !current() || !v.owner.BackupActive() || ctx.Err() != nil {
		return
	}
	c.stats.update(v.host, func(e *evidence, n *counts) {
		if c.serviceFile != "" {
			e.Service = v.host
		}
		n.Promoted++
		e.Healthy = ""
		e.HealthyUntil = 0
		e.Confirmed = v.scope
		e.Expires = until.Unix()
	})
	if dst := c.bindVerifiedLocked(v.host, v.pin); len(c.extra) > 0 && dst.IsValid() && v.selected != nil {
		c.quicBindings[dst] = quicBinding{v.owner, v.selected}
	}
	c.flushSoon()
	if c.assets && rootPeer(v.host) != "" {
		select {
		case c.jobs <- related{host: v.host, pin: v.pin, source: v.owner, dial: v.dial}:
		default:
		}
	}
}
func (c *controller) flushSoon() {
	select {
	case c.flush <- struct{}{}:
	default:
	}
}
func (c *controller) background(ctx context.Context) func() {
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case v := <-c.checks:
					wait := 750 * time.Millisecond
					if c.releaseStalled && c.current().Profile == "fast" && c.stats.get(v.host).Reason == "body_cutoff" {
						wait = 250 * time.Millisecond
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(wait):
					}
					c.verifyRoute(ctx, v)
				}
			}
		})
	}
	if c.pair || c.assets || c.cut || c.detect {
		for range 2 {
			wg.Go(func() { c.relatedWorker(ctx) })
		}
	}
	return wg.Wait
}
func (c *controller) forgetLocked(h string) {
	c.stats.Lock()
	id := keyOf(h)
	if e, ok := c.stats.entries[id]; ok && (e.Confirmed != "" || e.Healthy != "") {
		e.Healthy = ""
		e.HealthyUntil = 0
		e.Service = ""
		e.Confirmed = ""
		e.Expires = 0
		c.stats.entries[id] = e
		c.stats.dirty = true
		c.flushSoon()
	}
	c.stats.Unlock()
}
