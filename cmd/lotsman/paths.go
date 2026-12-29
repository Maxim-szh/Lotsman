package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"example.org/lotsman/gate"
)

type candidate struct {
	ip      netip.Addr
	ok      bool
	failure gate.Failure
}

// A negative vote requires unanimity. A positive TLS handshake wins immediately.
func (c *controller) compare(ctx context.Context, h string, ips []netip.Addr) (netip.Addr, gate.Failure) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan candidate, len(ips))
	for _, ip := range ips {
		go func() {
			start := time.Now()
			ok, f := c.check(ctx, h, c.direct(ip))
			if ok && ctx.Err() == nil {
				c.stats.sample(time.Since(start))
			}
			results <- candidate{ip, ok, f}
		}()
	}
	var vote gate.Failure
	for i := range ips {
		select {
		case <-ctx.Done():
			return netip.Addr{}, gate.Inconclusive
		case r := <-results:
			if r.ok {
				return r.ip, gate.Inconclusive
			}
			if i == 0 {
				vote = r.failure
			} else {
				vote = mergeFailure(vote, r.failure)
			}
		}
	}
	return netip.Addr{}, vote
}
func (c *controller) choose(ips []netip.Addr, preferred *atomic.Pointer[netip.Addr]) gate.Dial {
	return func(ctx context.Context) (net.Conn, error) {
		list := slices.Clone(ips)
		if p := preferred.Load(); p != nil {
			if j := slices.Index(list, *p); j > 0 {
				list[0], list[j] = list[j], list[0]
			}
		}
		return c.dialFirst(ctx, list, 250*time.Millisecond)
	}
}
func (c *controller) observe(h string, backup bool, dial gate.Dial) gate.Dial {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := dial(ctx)
		c.stats.update(h, func(e *evidence, n *counts) {
			if err != nil {
				n.Failed++
				e.Route = "failed"
				return
			}
			if backup {
				n.Backup++
				e.Route = "backup"
			} else {
				n.Direct++
				e.Route = "direct"
			}
		})
		if err != nil || !c.monitor {
			return conn, err
		}
		var idle time.Duration
		if c.cut && !backup {
			idle = 8 * time.Second
			if c.current().Profile == "fast" {
				idle = min(idle, max(3*time.Second, 10*c.stats.fastBase()))
			}
		}
		return &observed{Conn: conn, idle: idle, note: func(size int64, end error) {
			repeat := false
			c.stats.update(h, func(e *evidence, n *counts) {
				if (errors.Is(end, syscall.ECONNRESET) || errors.Is(end, syscall.ETIMEDOUT)) && size >= 4096 && size <= 65536 {
					kb := size / 1024
					n.Cuts++
					if errors.Is(end, syscall.ETIMEDOUT) {
						n.BodyIdle++
					} else {
						n.BodyReset++
					}
					if recentCut(e.CutTime) && e.LastBackup == backup && e.Cuts > 0 && kb >= e.LastKB-1 && kb <= e.LastKB+1 {
						e.Cuts++
						n.Repeated++
						repeat = true
					} else {
						e.Cuts = 1
					}
					e.CutTime = time.Now().Unix()
					e.LastKB = kb
					e.LastBackup = backup
					if backup {
						e.Score = max(0, e.Score-20)
					}
				} else if errors.Is(end, io.EOF) && size > 4096 {
					e.Cuts = 0
					if !backup {
						e.Score = max(0, e.Score-20)
					}
				}
			})
			if repeat {
				c.invalidate(h)
			}
			if repeat || errors.Is(end, syscall.ETIMEDOUT) || errors.Is(end, syscall.ECONNRESET) {
				if c.cut && !backup && size >= 12000 && size <= 65536 {
					if peer, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
						c.queueCut(h, peer.AddrPort().Addr().Unmap())
					}
				}
			}
		}}, nil
	}
}

func subsetWithPin(old, current []netip.Addr, pin netip.Addr) bool {
	if !slices.Contains(current, pin) {
		return false
	}
	for _, a := range current {
		if !slices.Contains(old, a) {
			return false
		}
	}
	return true
}

// A mixed transport vote requires positive network failure evidence on
// every address. Unknown TLS errors and certificate errors veto the round.
func mergeFailure(a, b gate.Failure) gate.Failure {
	if a == b {
		return a
	}
	transport := func(f gate.Failure) bool {
		return f == gate.ConnectTimeout || f == gate.TLSStall || f == gate.EarlyReset || f == gate.MixedTransport
	}
	if transport(a) && transport(b) {
		return gate.MixedTransport
	}
	return gate.Inconclusive
}
