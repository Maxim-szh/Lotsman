package gate

import (
	"context"
	"time"
)

// Promotion captures a particular lease. A job that finishes after eviction,
// revocation or a new decision cannot extend the newer route.
func (g *Gate) Promotion(h string, probes Probes) func(context.Context, time.Time) bool {
	g.mu.Lock()
	version, cause, lease := g.generation, g.cause, g.until
	g.mu.Unlock()
	return func(ctx context.Context, until time.Time) bool {
		if cause == Inconclusive || !g.eligible(h) || !g.now().Before(lease) || !until.After(lease) {
			return false
		}
		g.mu.Lock()
		current := g.generation == version && g.until.Equal(lease)
		g.mu.Unlock()
		if !current || ctx.Err() != nil {
			return false
		}
		observed := round(ctx, probes)
		allowed := g.eligible(h)
		ok := observed == cause && allowed
		g.mu.Lock()
		defer g.mu.Unlock()
		if ctx.Err() != nil || g.generation != version || !g.until.Equal(lease) || !g.now().Before(lease) {
			return false
		}
		g.generation++
		g.cause = Inconclusive
		if !ok {
			// Different transport errors can alternate. Both controls and
			// the backup still passed. Keep only the original short lease.
			if allowed && transportFailure(cause) && transportFailure(observed) {
				return false
			}
			g.until = time.Time{}
			return false
		}
		g.until = until
		return true
	}
}

// Restore is only used on a new gate for a policy-checked address set.
func (g *Gate) Restore(h string, until time.Time) bool {
	if !g.eligible(h) || !until.After(g.now()) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running || g.generation != 0 || !g.until.IsZero() {
		return false
	}
	g.generation++
	g.until = until
	return true
}
