package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

func TestSharedQueue(t *testing.T) {
	entered, free := make(chan struct{}), make(chan struct{})
	var calls, busy atomic.Int32
	check := queuedChecks(1, 1, 25*time.Millisecond, func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if calls.Add(1) == 1 {
			close(entered)
			<-free
		}
		return true, gate.Inconclusive
	}, func() { busy.Add(1) })
	done := make(chan struct{})
	go func() { check(t.Context(), "first", nil); close(done) }()
	<-entered
	ok, f := check(t.Context(), "busy", nil)
	close(free)
	<-done
	if ok || f != gate.Inconclusive || calls.Load() != 1 || busy.Load() != 1 {
		t.Fatal("overload treated as evidence")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if ok, _ := check(ctx, "cancelled", nil); ok {
		t.Fatal("cancelled")
	}
	if ok, _ := check(t.Context(), "next", nil); !ok || calls.Load() != 2 {
		t.Fatal("slot leak")
	}
}

func TestThreeFullAddressSets(t *testing.T) {
	var c controller
	started, release := make(chan struct{}, 24), make(chan struct{})
	defer close(release)
	probe := c.probeQueue(func(context.Context, string, gate.Dial) (bool, gate.Failure) {
		started <- struct{}{}
		<-release
		return true, gate.Inconclusive
	})
	ctx := t.Context()
	for range 24 {
		go probe(ctx, "example.org", nil)
	}
	timeout := time.After(2 * time.Second)
	for range 24 {
		select {
		case <-started:
		case <-timeout:
			t.Fatal("three address sets must fit")
		}
	}
}
