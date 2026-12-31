package main

import (
	"example.org/lotsman/internal/relay"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkUDPPolicy(b *testing.B) {
	cfg := config{listen: "0.0.0.0:18082", client: "10.0.0.2", guarded: true, relayUDP: true}
	for i := range 24 {
		if i != 0 {
			cfg.quic += ","
		}
		cfg.quic += fmt.Sprintf("h%d.example.org=198.19.255.%d@%s", i, i+1, ip)
	}
	c, err := baseConfig().build()
	if err != nil {
		b.Fatal(err)
	}
	if err = c.configureQUIC(cfg); err != nil {
		b.Fatal(err)
	}
	for _, h := range c.dedicated {
		k := h + "|" + ip.String() + "|" + ip.String()
		c.stats.update(h, func(e *evidence, _ *counts) {
			e.Confirmed = keyOf(c.routeScope + "|" + k)
			e.Expires = time.Now().Add(time.Hour).Unix()
		})
		if _, err = c.target(h, []netip.Addr{ip}, ip); err != nil {
			b.Fatal(err)
		}
		c.noteDNS(h, []netip.Addr{ip})
	}
	for i := range 96 {
		c.cache[fmt.Sprintf("peer%d.example.org|1.1.1.1|1.1.1.1", i)] = new(relay.Relay)
	}
	dst := netip.MustParseAddr("198.19.255.1")
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := c.udpEndpoint(dst, "local"); !ok {
			b.Fatal("route lost")
		}
	}
}
