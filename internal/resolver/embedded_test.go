package resolver

import (
	"github.com/miekg/dns"
	"testing"
)

func TestEmbeddedChain(t *testing.T) {
	for _, tc := range []struct {
		rr string
		ok bool
	}{
		{"b.example. IN A 1.1.1.1", true}, {"b.example. IN A 127.0.0.1", false}, {"c.example. IN A 1.1.1.1", false}, {"b.example. IN CNAME a.example.", false}} {
		r := new(dns.Msg)
		for _, s := range []string{"a.example. IN CNAME b.example.", tc.rr} {
			rr, err := dns.NewRR(s)
			if err != nil {
				t.Fatal(err)
			}
			r.Answer = append(r.Answer, rr)
		}
		if _, err := addresses("a.example.", r); (err == nil) != tc.ok {
			t.Fatal(tc.rr)
		}
	}
}
