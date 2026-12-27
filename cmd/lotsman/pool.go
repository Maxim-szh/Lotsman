package main

import (
	"context"
	"time"

	"example.org/lotsman/gate"
)

// All foreground, control and alternate TLS checks share this admission
// queue. Time spent waiting for a worker is never a remote timeout.
func (c *controller) probeQueue(run checkFunc) checkFunc {
	return queuedChecks(24, 32, 1100*time.Millisecond, run, func() {
		c.stats.Lock()
		c.stats.total.QueueVeto++
		c.stats.Unlock()
	})
}

func queuedChecks(active, waiting int, patience time.Duration, run checkFunc, busy func()) checkFunc {
	slots := make(chan struct{}, active)
	pending := make(chan struct{}, waiting)
	return func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if ctx.Err() != nil {
			return false, gate.Inconclusive
		}
		select {
		case slots <- struct{}{}:
		default:
			select {
			case pending <- struct{}{}:
			default:
				busy()
				return false, gate.Inconclusive
			}
			timer := time.NewTimer(patience)
			acquired := false
			select {
			case slots <- struct{}{}:
				acquired = true
			case <-ctx.Done():
			case <-timer.C:
				if ctx.Err() == nil {
					busy()
				}
			}
			timer.Stop()
			<-pending
			if !acquired {
				return false, gate.Inconclusive
			}
		}
		defer func() { <-slots }()
		if ctx.Err() != nil {
			return false, gate.Inconclusive
		}
		return run(ctx, h, d)
	}
}
