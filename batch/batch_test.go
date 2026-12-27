package batch

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var started atomic.Int32
	both := make(chan struct{})
	work := func(ctx context.Context, s string) error {
		if started.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !Run(ctx, []string{"a", "b"}, work, nil) || Run(ctx, []string{"a", "a"}, work, nil) {
		t.Fatal("overlap/duplicate")
	}
	if Run(ctx, []string{"a", "b"}, func(context.Context, string) error { return errors.New("offline") }, nil) {
		t.Fatal("failed worker")
	}
	cancel()
	if Run(ctx, []string{"a", "b"}, work, nil) {
		t.Fatal("cancel")
	}
}
func TestFastResultBeforeSlowWorker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	release := make(chan struct{})
	for _, slow := range []string{"one", "two"} {
		got := ""
		run := func(ctx context.Context, s string) error {
			if s != slow {
				return nil
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if !Run(ctx, []string{"one", "two"}, run, func(s string) { got = s; close(release) }) || got == slow || got == "" {
			t.Fatal("fast result blocked")
		}
		release = make(chan struct{})
	}
}
func TestBrokenWorkerCannotAnnounce(t *testing.T) {
	got := ""
	if Run(t.Context(), []string{"one", "two"}, func(_ context.Context, s string) error {
		if s == "one" {
			return errors.New("failed")
		}
		return nil
	}, func(s string) { got = s }) || got != "two" {
		t.Fatal("wrong worker promoted")
	}
}
