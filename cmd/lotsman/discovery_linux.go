package main

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// The kernel records destination addresses only for pre-approved dedicated
// endpoints. A hint can schedule normal verification, never grant a route.
func (c *controller) watchQUIC(ctx context.Context, enable bool) error {
	batch := "flush set ip lotsman quic_watch\nflush set ip lotsman quic_seen\n"
	if enable {
		for ip := range c.dedicated {
			batch += fmt.Sprintf("add element ip lotsman quic_watch { %s }\n", ip)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(batch)
	return cmd.Run()
}
func (c *controller) readHints(ctx context.Context, last map[netip.Addr]time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "nft", "-n", "list", "set", "ip", "lotsman", "quic_seen").Output()
	if err != nil {
		return err
	}
	now := time.Now()
	for _, token := range strings.Fields(string(b)) {
		ip, e := netip.ParseAddr(strings.Trim(token, ",{}"))
		h, ok := c.dedicated[ip]
		if e != nil || !ok || c.excluded(h) || now.Sub(last[ip]) < 30*time.Second {
			continue
		}
		c.mu.Lock()
		conflict := c.quicConflict[ip]
		c.mu.Unlock()
		if conflict {
			continue
		}
		select {
		case c.jobs <- related{host: h, pin: ip, quic: true}:
			c.quicHints.Add(1)
			last[ip] = now
		default:
		}
	}
	return nil
}
func (c *controller) discoverQUIC(ctx context.Context) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	if err := c.watchQUIC(ctx, true); err != nil {
		cancel()
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		last := map[netip.Addr]time.Time{}
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if c.readHints(ctx, last) != nil {
					c.quicHintErrors.Add(1)
				}
			}
		}
	}()
	return func() { cancel(); <-done; _ = c.watchQUIC(context.Background(), false) }, nil
}
