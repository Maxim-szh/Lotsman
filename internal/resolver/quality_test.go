package resolver

import (
	"github.com/miekg/dns"
	"net/netip"
	"testing"
	"time"
)

func TestEndpointOrder(t *testing.T) {
	var q Quality
	a, b := netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")
	check := func(h string, want netip.Addr) {
		t.Helper()
		ips := []netip.Addr{a, b}
		q.Order(h, ips)
		if ips[0] != want || ips[0] == ips[1] {
			t.Fatal(ips)
		}
	}
	q.Note("a.test", a, false)
	check("a.test", a)
	q.Note("a.test", a, false)
	check("A.TEST.", b)
	check("b.test", a)
	q.Note("a.test", a, true)
	check("a.test", a)
	q.Note("b.test", b, true)
	check("b.test", b)
	q.entries[endpoint{"b.test", b}] = sample{time.Now().Add(-time.Second), 1}
	check("b.test", a)
	r := new(dns.Msg)
	for _, line := range []string{"a.test. 75 IN CNAME cdn.test.", "cdn.test. 900 IN A 8.8.8.8", "cdn.test. 900 IN A 1.1.1.1"} {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		r.Answer = append(r.Answer, rr)
	}
	q.orderAnswer("a.test", r)
	if r.Answer[1].(*dns.A).A.String() != a.String() || r.Answer[2].(*dns.A).A.String() != b.String() || r.Answer[1].Header().Ttl != 900 || r.Answer[0].Header().Ttl != 75 {
		t.Fatal(r)
	}
}
