package main

import (
	"context"
	"net"
	"sync"

	"example.org/lotsman/gate"
)

// One instance per approved authority. A round never borrows a success
// from another path. A failed round can only change the next attempt.
type routes struct {
	mu         sync.Mutex
	dial       []gate.Dial
	selected   int
	generation uint64
	proofs     int
	test       func(context.Context, gate.Dial) bool
}

func (r *routes) current() (gate.Dial, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dial[r.selected], r.generation
}
func (r *routes) finish(gen uint64, ok bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if gen != r.generation {
		return false
	}
	if !ok {
		r.selected = (r.selected + 1) % len(r.dial)
		r.generation++
		r.proofs = 0
	}
	return ok
}
func (r *routes) verify(ctx context.Context) bool {
	d, g := r.current()
	ok := r.test(ctx, d)
	if ctx.Err() != nil {
		return false
	}
	if !ok {
		return r.finish(g, false)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if g != r.generation {
		return false
	}
	if r.proofs < 2 {
		r.proofs++
	}
	return true
}
func (r *routes) open(ctx context.Context) (net.Conn, error) {
	r.mu.Lock()
	if r.proofs < 2 {
		r.mu.Unlock()
		return nil, gate.ErrKeep
	}
	d, g := r.dial[r.selected], r.generation
	r.mu.Unlock()
	c, err := d(ctx)
	if ctx.Err() != nil || !r.finish(g, err == nil && c != nil) {
		if c != nil {
			c.Close()
		}
		return nil, gate.ErrKeep
	}
	return c, nil
}
