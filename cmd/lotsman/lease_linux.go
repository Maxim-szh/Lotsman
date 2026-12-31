package main

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"
)

// The deployment owns an otherwise empty, dedicated set. Updating it in
// one nft transaction leaves no gap. Kernel expiry also covers SIGKILL.
func lease(client netip.Addr) error {
	return updateLease(client, nil)
}
func updateLease(client netip.Addr, targets func() []netip.Addr) error {
	return applyLease(client, targets, false)
}
func applyLease(client netip.Addr, targets func() []netip.Addr, relay bool, extra ...netip.Addr) error {
	batch := "flush set ip lotsman active\n"
	if client.IsValid() {
		for _, member := range append([]netip.Addr{client}, extra...) {
			if !member.Is4() || !member.IsPrivate() {
				return fmt.Errorf("invalid client")
			}
			batch += fmt.Sprintf("add element ip lotsman active { %s timeout 6s }\n", member)
		}
	}
	if targets != nil {
		set := "quic_fallback"
		if relay {
			set = "quic_relay"
		}
		batch += "flush set ip lotsman quic_fallback\nflush set ip lotsman quic_relay\n"
		if client.IsValid() {
			for _, ip := range targets() {
				if !ip.Is4() {
					return fmt.Errorf("invalid fallback")
				}
				batch += fmt.Sprintf("add element ip lotsman %s { %s timeout 6s }\n", set, ip)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(batch)
	return cmd.Run()
}
func keepLease(ctx context.Context, client netip.Addr) (func(), error) {
	return keepTargets(ctx, client, nil, nil)
}
func keepTargets(ctx context.Context, client netip.Addr, targets func() []netip.Addr, lost func()) (func(), error) {
	return maintainLease(ctx, client, targets, lost, false)
}
func maintainLease(ctx context.Context, client netip.Addr, targets func() []netip.Addr, lost func(), relay bool, extra ...netip.Addr) (func(), error) {
	return maintainPublishedLease(ctx, client, targets, lost, relay, nil, extra...)
}
func maintainPublishedLease(ctx context.Context, client netip.Addr, targets func() []netip.Addr, lost func(), relay bool, publish func([]netip.Addr, time.Time), extra ...netip.Addr) (func(), error) {
	renew := func() error {
		if publish == nil || targets == nil {
			return applyLease(client, targets, relay, extra...)
		}
		started := time.Now()
		current := targets()
		if err := applyLease(client, func() []netip.Addr { return current }, relay, extra...); err != nil {
			return err
		}
		publish(current, started)
		return nil
	}
	if err := renew(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				applyLease(netip.Addr{}, targets, relay)
				return
			case <-ticker.C:
				if renew() != nil {
					if lost != nil {
						lost()
					}
					_ = applyLease(netip.Addr{}, targets, relay)
					return
				}
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}
