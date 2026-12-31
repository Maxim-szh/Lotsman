package main

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPathPenalty(t *testing.T) {
	p := exitPool{exits: make([]exitState, 2)}
	now := time.Now()
	p.record(0, false, now)
	if p.eligible(now)[0] != 1 {
		t.Fatal("failed exit ranked first")
	}
	p.record(0, false, now)
	p.record(0, false, now.Add(31*time.Second))
	if len(p.eligible(now.Add(62*time.Second))) != 1 {
		t.Fatal("cooldown")
	}
	p.record(0, true, now.Add(92*time.Second))
	if p.eligible(now.Add(93 * time.Second))[0] != 0 {
		t.Fatal("recovery")
	}
}
func TestDuplicateCDN(t *testing.T) {
	c := fixture(t)
	ips := make([]netip.Addr, 12)
	for i := range ips {
		ips[i] = ip
	}
	c.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil }
	if got := c.lookupPublic(t.Context(), "www.example.org"); len(got) != 1 || got[0] != ip {
		t.Fatal(got)
	}
	ips[11] = netip.MustParseAddr("127.0.0.1")
	if len(c.lookupPublic(t.Context(), "www.example.org")) != 0 {
		t.Fatal("mixed DNS result accepted")
	}
}
func TestTruncationEvidence(t *testing.T) {
	a := fragment{length: -1, received: 15500}
	b := a
	b.received += 3000
	if wireMatch(32, a) || !sameCut(a, b) {
		t.Fatal("wire mismatch")
	}
	b.prefix[0]++
	if sameCut(a, b) {
		t.Fatal("different documents")
	}
}

func TestEarlyResetQueue(t *testing.T) {
	c := fixture(t)
	c.cut = true
	c.jobs = make(chan related, 2)
	c.earlyReset("www.example.org", netip.MustParseAddr("127.0.0.1"))
	c.earlyReset("www.example.org", ip)
	c.earlyReset("www.example.org", ip)
	if len(c.jobs) != 1 {
		t.Fatal("rate or address guard")
	}
	task := <-c.jobs
	if !task.early || task.pin != ip || task.source != nil {
		t.Fatal("wrong task")
	}
}
