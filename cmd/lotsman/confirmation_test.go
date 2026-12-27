package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

func TestThirdRound(t *testing.T) {
	for _, mode := range []string{"save", "invalidate", "recover"} {
		t.Run(mode, func(t *testing.T) {
			const host = "example.com"
			c := fixture(t)
			path := filepath.Join(t.TempDir(), "history")
			var count atomic.Int32
			entered, release := make(chan struct{}), make(chan struct{})
			c.alternate = func(netip.Addr) gate.Dial {
				return func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
			}
			c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
				if h != host {
					return true, gate.Inconclusive
				}
				conn, err := d(ctx)
				if err == nil {
					conn.Close()
					return true, gate.Inconclusive
				}
				if count.Add(1) == 3 {
					close(entered)
					select {
					case <-ctx.Done():
						return false, gate.Inconclusive
					case <-release:
					}
					if mode == "recover" {
						return true, gate.Inconclusive
					}
				}
				return false, gate.EarlyReset
			}
			stop := c.maintenance(t.Context(), path)
			defer stop()
			r, e := c.target(host, []netip.Addr{ip}, ip)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := r.Open(ctx)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
			cancel()
			if !r.BackupActive() || c.stats.get(host).Confirmed != "" {
				t.Fatal("premature save")
			}
			select {
			case <-entered:
			case <-time.After(4 * time.Second):
				t.Fatal("missing third check")
			}
			if mode == "invalidate" {
				c.invalidate(host)
			}
			close(release)
			if mode != "save" {
				deadline := time.Now().Add(2 * time.Second)
				for r.BackupActive() && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if r.BackupActive() {
					t.Fatal("route retained")
				}

				if c.stats.get(host).Confirmed != "" {
					t.Fatal("invalid confirmation")
				}

				return
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				data, e := os.ReadFile(path)
				if e == nil && strings.Contains(string(data), "Confirmed") {
					if strings.Contains(string(data), host) || strings.Contains(string(data), ip.String()) {
						t.Fatal("plaintext identity")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("not persisted")
				}
				time.Sleep(10 * time.Millisecond)
			}
			for _, different := range []bool{false, true} {
				next := fixture(t)
				if different {
					next.routeScope = "another"
				}
				if e := next.stats.load(path); e != nil {
					t.Fatal(e)
				}
				restored, e := next.target(host, []netip.Addr{ip}, ip)
				if e != nil || restored.BackupActive() == different {
					t.Fatal("wrong restored route")
				}
				next.invalidate(host)
				if next.stats.get(host).Confirmed != "" {
					t.Fatal("not cleared")
				}
			}
		})
	}
}
