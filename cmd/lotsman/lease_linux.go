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
	batch := "flush set ip lotsman active\n"
	if client.IsValid() {
		if !client.Is4() || !client.IsPrivate() {
			return fmt.Errorf("invalid client")
		}
		batch += fmt.Sprintf("add element ip lotsman active { %s timeout 6s }\n", client)
	}
	if targets != nil {
		batch += "flush set ip lotsman quic_fallback\n"
		if client.IsValid() {
			for _, ip := range targets() {
				if !ip.Is4() {
					return fmt.Errorf("invalid fallback")
				}
				batch += fmt.Sprintf("add element ip lotsman quic_fallback { %s timeout 6s }\n", ip)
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
	return keepTargets(ctx, client, nil)
}
func keepTargets(ctx context.Context, client netip.Addr, targets func() []netip.Addr) (func(), error) {
	if err := updateLease(client, targets); err != nil {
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
				updateLease(netip.Addr{}, targets)
				return
			case <-ticker.C:
				if updateLease(client, targets) != nil {
					return
				}
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}
