// Package batch coordinates two independent read-only checks.
package batch

import (
	"context"
	"sync"
)

// Check reports an error if no usable result could be produced.
type Check func(context.Context, string) error

// Run executes two distinct jobs. It announces the first completed usable
// result once, then waits for both workers. The callback must not block.
// A successful job says nothing about whether a route should change.
func Run(ctx context.Context, slots []string, run Check, announce func(string)) bool {
	if ctx.Err() != nil || run == nil || len(slots) != 2 || slots[0] == slots[1] {
		return false
	}
	var wg sync.WaitGroup
	var first sync.Once
	var ok [2]bool
	for i, s := range slots {
		wg.Go(func() {
			ok[i] = run(ctx, s) == nil
			if ok[i] && ctx.Err() == nil && announce != nil {
				first.Do(func() { announce(s) })
			}
		})
	}
	wg.Wait()
	return ctx.Err() == nil && ok[0] && ok[1]
}
