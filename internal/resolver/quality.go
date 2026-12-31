package resolver

import (
	"github.com/miekg/dns"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Quality is per controller, memory only. Never reuse an address outside
// the current DNS answer, even during an outage.
type Quality struct {
	mu      sync.Mutex
	entries map[endpoint]sample
}
type endpoint struct {
	host string
	ip   netip.Addr
}
type sample struct {
	until  time.Time
	streak int
}

func (q *Quality) Note(h string, ip netip.Addr, ok bool) {
	if q == nil || !ip.Is4() || h == "" {
		return
	}
	k := endpoint{strings.ToLower(strings.TrimSuffix(h, ".")), ip}
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	if q.entries == nil {
		q.entries = make(map[endpoint]sample)
	}
	if _, exists := q.entries[k]; !exists && len(q.entries) >= 1024 {
		for old := range q.entries {
			delete(q.entries, old)
			break
		}
	}
	s := q.entries[k]
	if now.After(s.until) {
		s.streak = 0
	}
	if ok {
		s.streak = min(5, max(0, s.streak)+1)
	} else {
		s.streak = max(-5, min(0, s.streak)-1)
	}
	ttl := time.Minute * time.Duration(s.streak)
	if s.streak < 0 {
		ttl = 15 * time.Second << (-s.streak - 1)
	}
	q.entries[k] = sample{now.Add(ttl), s.streak}
}
func (q *Quality) Order(h string, ips []netip.Addr) {
	if q == nil || len(ips) < 2 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	now := time.Now()
	rank := func(ip netip.Addr) int {
		s := q.entries[endpoint{h, ip}]
		if now.Before(s.until) {
			if s.streak > 0 {
				return 1
			}
			if s.streak <= -2 {
				return -1
			}
		}
		return 0
	}
	for i := 1; i < len(ips); i++ {
		for j := i; j > 0 && rank(ips[j]) > rank(ips[j-1]); j-- {
			ips[j], ips[j-1] = ips[j-1], ips[j]
		}
	}
}
func (q *Quality) orderAnswer(h string, r *dns.Msg) {
	if q == nil || len(r.Answer) < 2 || len(r.Answer) > 64 {
		return
	}
	var records []*dns.A
	var ips []netip.Addr
	for _, rr := range r.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if len(records) > 0 && !strings.EqualFold(records[0].Hdr.Name, a.Hdr.Name) {
			return
		}
		ip, ok := netip.AddrFromSlice(a.A)
		if !ok || !ip.Unmap().Is4() || !public(a.A) {
			return
		}
		records = append(records, a)
		ips = append(ips, ip.Unmap())
	}
	q.Order(h, ips)
	for i, a := range records {
		a.A = ips[i].AsSlice()
	}
}
