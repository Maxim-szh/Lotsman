package resolver

import (
	"context"
	"github.com/miekg/dns"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestSelectStandalone(t *testing.T) {
	q := new(dns.Msg).SetQuestion("cdn.example.org.", dns.TypeA)
	answer := func(ip string) *dns.Msg {
		r := new(dns.Msg).SetReply(q)
		a, _ := dns.NewRR("cdn.example.org. 10 IN A " + ip)
		r.Answer = []dns.RR{a}
		return r
	}
	a, b := answer("1.1.1.1"), answer("8.8.8.8")
	var count atomic.Int32
	s := newSelector("cdn.example.org")
	s.probe = func(_ context.Context, ip netip.Addr) bool { count.Add(1); return ip.String() == "8.8.8.8" }
	pick := func(x, y *dns.Msg) *dns.Msg {
		ch := make(chan *dns.Msg, 2)
		ch <- x
		ch <- y
		return s.pick(context.Background(), q, ch, 2)
	}
	if pick(a, nil) != a || pick(a, b) != b || pick(b, nil) != b || count.Load() != 2 {
		t.Fatal("selection/cache")
	}
	local := answer("192.168.1.1")
	if pick(local, b) != local || count.Load() != 2 {
		t.Fatal("private")
	}
	negative := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	if pick(negative, b) != negative {
		t.Fatal("negative")
	}
	mixed := answer("1.1.1.1")
	mixed.Answer = append(mixed.Answer, b.Answer[0])
	if pick(mixed, nil).Answer[0].(*dns.A).A.String() != "8.8.8.8" {
		t.Fatal("order")
	}
}
