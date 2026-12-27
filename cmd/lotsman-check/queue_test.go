package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func plans(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	for _, slot := range []string{"one", "two"} {
		if err := os.Mkdir(slot, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(slot+"/request", []byte(slot+".org 4 2 8 8.8.8.1 8.8.8.2 8.8.8.3 8.8.8.4"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
func TestQueueOvertake(t *testing.T) {
	plans(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var live, calls atomic.Int32
	release := make(chan struct{})
	ok := queue(ctx, func(j job) check {
		return func(ctx context.Context, _ netip.Addr) (result, error) {
			if live.Add(1) > 4 {
				t.Error("connection limit")
			}
			defer live.Add(-1)
			calls.Add(1)
			if j.host == "one.org" {
				select {
				case <-release:
				case <-ctx.Done():
					return result{}, ctx.Err()
				}
			}
			return result{kind: "timeout"}, nil
		}
	}, func(slot string) {
		b, e := os.ReadFile(slot + "/result")
		if slot != "two" || e != nil || !strings.HasSuffix(string(b), " transport\n") {
			t.Error("premature or wrong notice")
		}
		close(release)
	})
	if !ok || calls.Load() != 8 || live.Load() != 0 {
		t.Fatal("lost worker")
	}
}
func TestQueueError(t *testing.T) {
	plans(t)
	announced := ""
	ok := queue(t.Context(), func(j job) check {
		return func(context.Context, netip.Addr) (result, error) {
			if j.host == "one.org" {
				return result{}, errors.New("failure")
			}
			return result{}, nil
		}
	}, func(s string) { announced = s })
	if ok || announced != "two" {
		t.Fatal("lost fallback")
	}
	if _, err := os.Stat("one/result"); !os.IsNotExist(err) {
		t.Fatal("false evidence")
	}
}
func TestQueueReject(t *testing.T) {
	plans(t)
	b, _ := os.ReadFile("one/request")
	for _, bad := range []string{string(b), "bad.org 2 2 8 127.0.0.1"} {
		if err := os.WriteFile("two/request", []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if queue(t.Context(), func(job) check { t.Error("launched"); return nil }, func(string) { t.Error("announced") }) {
			t.Fatal("invalid job")
		}
	}
}
