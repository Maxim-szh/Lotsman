package resolver

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Only explicitly configured A questions reach the selector. Never synthesize
// records, combine RRsets or use an IP absent from the current answers.
type selector struct {
	host    string
	mu      sync.Mutex
	slots   chan struct{}
	samples map[netip.Addr]*observation
	probe   func(context.Context, netip.Addr) bool
}
type observation struct {
	done  chan struct{}
	ok    bool
	until time.Time
}

func newSelector(host string) *selector {
	return &selector{host: host, slots: make(chan struct{}, 4), samples: make(map[netip.Addr]*observation), probe: func(ctx context.Context, ip netip.Addr) bool {
		d := net.Dialer{}
		c, e := d.DialContext(ctx, "tcp4", netip.AddrPortFrom(ip, 443).String())
		if e != nil {
			return false
		}
		c.Close()
		return true
	}}
}
func (s *selector) check(ctx context.Context, ip netip.Addr) bool {
	if !ip.Is4() || !public(net.IP(ip.AsSlice())) {
		return false
	}
	s.mu.Lock()
	now := time.Now()
	for k, r := range s.samples {
		if !r.until.IsZero() && !now.Before(r.until) {
			delete(s.samples, k)
		}
	}
	r := s.samples[ip]
	if r == nil {
		select {
		case s.slots <- struct{}{}:
		default:
			s.mu.Unlock()
			return false
		}
		if len(s.samples) >= 64 {
			<-s.slots
			s.mu.Unlock()
			return false
		}
		r = &observation{done: make(chan struct{})}
		s.samples[ip] = r
		go func() {
			// Bound the lifetime independently of the first requester. Another
			// concurrent query may be waiting on the same connection attempt.
			child, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
			defer cancel()
			ok := s.probe(child, ip)
			s.mu.Lock()
			r.ok = ok
			ttl := 5 * time.Second
			if ok {
				ttl = 45 * time.Second
			}
			r.until = time.Now().Add(ttl)
			close(r.done)
			<-s.slots
			s.mu.Unlock()
		}()
	}
	s.mu.Unlock()
	select {
	case <-r.done:
		return r.ok
	case <-ctx.Done():
		return false
	}
}
func (s *selector) pick(ctx context.Context, q *dns.Msg, ch <-chan *dns.Msg, n int) *dns.Msg {
	type result struct {
		msg *dns.Msg
		ip  netip.Addr
		ok  bool
	}
	ready := make(chan result, 4*n)
	var first *dns.Msg
	var deadline <-chan time.Time
	pending := 0
	for n > 0 || pending > 0 {
		select {
		case <-ctx.Done():
			return first
		case <-deadline:
			return first
		case r := <-ch:
			n--
			if r == nil {
				continue
			}
			if first == nil {
				first = r
				deadline = time.After(400 * time.Millisecond)
			}
			if r.Rcode != dns.RcodeSuccess {
				if r == first {
					return first
				}
				continue
			}
			ips, err := addresses(q.Question[0].Name, r)
			if err != nil || len(ips) == 0 {
				if r == first {
					return first
				}
				continue
			}
			for _, ip := range ips[:min(2, len(ips))] {
				pending++
				go func(m *dns.Msg, a netip.Addr) { ready <- result{m, a, s.check(ctx, a)} }(r, ip)
			}
		case v := <-ready:
			pending--
			if !v.ok {
				continue
			}
			var quality Quality
			quality.Note(strings.TrimSuffix(s.host, "."), v.ip, true)
			quality.orderAnswer(s.host, v.msg)
			return v.msg
		}
	}
	return first
}
func capTTL(r *dns.Msg, limit uint32) {
	for _, rr := range r.Answer {
		h := rr.Header()
		switch h.Rrtype {
		case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeCNAME:
			h.Ttl = min(h.Ttl, limit)
		}
	}
}
