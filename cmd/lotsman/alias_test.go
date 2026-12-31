package main

import (
	"github.com/miekg/dns"
	"net/netip"
	"testing"
	"time"
)

func aliasConfig(pairs string) config {
	return config{client: "10.0.0.2", guarded: true, relayUDP: true, listen: "0.0.0.0:18082", quic: pairs}
}
func TestAliasIsolation(t *testing.T) {
	c := fixture(t)
	a := netip.MustParseAddr("198.19.255.1")
	b := a.Next()
	h := "example.com"
	other := "example.org"
	if e := c.configureQUIC(aliasConfig(h + "=" + a.String() + "@" + ip.String() + "," + other + "=" + b.String() + "@" + ip.String())); e != nil {
		t.Fatal(e)
	}
	if c.udpKey(h, ip) != a || c.udpKey(other, ip) != b || c.originForUDP(a) != ip {
		t.Fatal("alias ownership")
	}
	k := h + "|" + ip.String() + "|" + ip.String()
	c.stats.update(h, func(e *evidence, _ *counts) {
		e.Confirmed = keyOf(c.routeScope + "|" + k)
		e.Expires = time.Now().Add(time.Hour).Unix()
	})
	for _, name := range []string{h, other} {
		if _, err := c.target(name, []netip.Addr{ip}, ip); err != nil {
			t.Fatal(err)
		}
		c.noteDNS(name, []netip.Addr{ip})
	}
	if set := c.quicSet(); len(set) != 1 || set[0] != a {
		t.Fatal("shared address or neighbor selected", set)
	}
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	if c.aliasAnswer(q).Rcode != dns.RcodeServerFailure {
		t.Fatal("uncommitted lease")
	}
	c.publishAliases(c.quicSet(), time.Now().Add(-5*time.Second))
	if c.aliasAnswer(q).Rcode != dns.RcodeServerFailure {
		t.Fatal("expired lease")
	}
	c.publishAliases(c.quicSet(), time.Now())
	checkAliasDNS(t, c, a)
	c.noteDNS(h, []netip.Addr{ip.Next()})
	if len(c.aliasAnswer(q).Answer) != 0 {
		t.Fatal("stale alias")
	}
	if len(c.quicSet()) != 0 {
		t.Fatal("stale origin")
	}
}
func TestAliasReject(t *testing.T) {
	first := "example.com=198.19.255.1@" + ip.String()
	for _, s := range []string{"example.com=198.19.255.1@127.0.0.1", "example.com=10.0.0.1@" + ip.String(), first + ",example.org=" + ip.String(), first + "," + first, first + ",example.com=198.19.255.2@" + ip.String()} {
		if fixture(t).configureQUIC(aliasConfig(s)) == nil {
			t.Fatal(s)
		}
	}
	cfg := aliasConfig(first)
	cfg.detect = true
	if fixture(t).configureQUIC(cfg) == nil {
		t.Fatal("unexpected discovery")
	}
}

func checkAliasDNS(t *testing.T, c *controller, want netip.Addr) {
	t.Helper()
	const addr = "127.0.0.1:38473"
	stop, err := c.serveAliasDNS(addr, func() { t.Error("listener stopped") })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, proto := range []string{"udp", "tcp"} {
		cl := dns.Client{Net: proto, Timeout: time.Second}
		for _, host := range []string{"Example.COM.", "example.org."} {
			q := new(dns.Msg).SetQuestion(host, dns.TypeA)
			r, _, err := cl.Exchange(q, addr)
			if err != nil {
				t.Fatal(err)
			}
			if host == "example.org." {
				if r.Rcode != dns.RcodeRefused || len(r.Answer) > 0 {
					t.Fatal("neighbor affected")
				}
			} else if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != want.String() || r.Answer[0].Header().Ttl != 1 {
				t.Fatal("missing or stale alias")
			}
		}
	}
}

func TestCombinedDNS(t *testing.T) {
	c := fixture(t)
	c.ordinaryDNS = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})
	const addr = "127.0.0.1:38474"
	stop, err := c.serveAliasDNS(addr, func() { t.Error("early stop") })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, proto := range []string{"udp", "tcp"} {
		cl := dns.Client{Net: proto, Timeout: time.Second}
		q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA)
		r, _, err := cl.Exchange(q, addr)
		if err != nil || r.Rcode != dns.RcodeNameError {
			t.Fatal("normal DNS fallback", err)
		}
	}
}
