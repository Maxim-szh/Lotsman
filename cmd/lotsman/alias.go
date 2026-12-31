package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"example.org/lotsman/internal/netpath"
	"github.com/miekg/dns"
)

// Only successful kernel transactions can authorize a short DNS answer.
// No DNS lookup, probing, or rule creation is triggered by an incoming query.
type aliasLease struct {
	until   time.Time
	records map[string]netip.Addr
}

func (c *controller) publishAliases(active []netip.Addr, started time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.quicOrigin) == 0 {
		return
	}
	lease := &aliasLease{started.Add(4 * time.Second), make(map[string]netip.Addr)}
	for _, a := range active {
		if _, ok := c.quicOrigin[a]; ok {
			lease.records[c.dedicated[a]] = a
		}
	}
	c.aliasReady.Store(lease)
}

func (c *controller) aliasAnswer(q *dns.Msg) *dns.Msg {
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	question := q.Question[0]
	h := strings.ToLower(strings.TrimSuffix(question.Name, "."))
	lease := c.aliasReady.Load()
	if lease == nil || !time.Now().Before(lease.until) {
		return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	}
	a, found := lease.records[h]
	if !found || !c.aliasValid(h, a) {
		return new(dns.Msg).SetRcode(q, dns.RcodeRefused)
	}
	reply := new(dns.Msg).SetReply(q)
	switch question.Qtype {
	case dns.TypeA:
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: a.AsSlice()}}
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
	default:
		return new(dns.Msg).SetRcode(q, dns.RcodeRefused)
	}
	return reply
}

func (c *controller) aliasValid(h string, a netip.Addr) bool {
	if owner, origin := c.mapping(a); origin == a || owner != h {
		return false
	}
	_, ok := c.udpEndpoint(a, "")
	return ok
}

// Refresh public records independently of the synthetic DNS endpoint.
func (c *controller) refreshAliases(ctx context.Context) {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var group sync.WaitGroup
			slots := make(chan struct{}, 4)
			for _, a := range c.quicSet() {
				if h, origin := c.mapping(a); origin != a {
					select {
					case slots <- struct{}{}:
					case <-ctx.Done():
						group.Wait()
						return
					}
					group.Add(1)
					go func() { defer group.Done(); defer func() { <-slots }(); c.resolve(ctx, h) }()
				}
			}
			group.Wait()
		}
	}
}

// Start both transports before accepting requests. A listener failure
// revokes the same transparent client lease as a relay failure.
func (c *controller) serveAliasDNS(addr string, lost func()) (func(), error) {
	udp, err := net.ListenPacket("udp4", addr)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
	if err != nil {
		udp.Close()
		return nil, err
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if r := c.aliasAnswer(q); r != nil {
			if r.Rcode != dns.RcodeSuccess && c.ordinaryDNS != nil {
				c.ordinaryDNS.ServeDNS(w, q)
				return
			}
			_ = w.WriteMsg(r)
		}
	})
	servers := []*dns.Server{{PacketConn: udp, Handler: handler}, {Listener: tcp, Handler: handler}}
	var wg sync.WaitGroup
	var closing atomic.Bool
	for _, srv := range servers {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		wg.Add(1)
		go func() {
			defer wg.Done()
			if srv.ActivateAndServe() != nil && !closing.Load() {
				lost()
			}
		}()
		<-ready
	}
	return func() {
		closing.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.ShutdownContext(ctx)
		}
		wg.Wait()
	}, nil
}

// Caller holds mu. Never recycle an address while cached DNS answers or
// datagrams from a previous owner may still exist.
func (c *controller) bindVerifiedLocked(h string, pin netip.Addr) netip.Addr {
	if !c.dynamicAliases {
		return c.udpKey(h, pin)
	}
	if c.excluded(h) || !netpath.Public(pin) || c.protectedIP(pin) {
		return netip.Addr{}
	}
	var dst netip.Addr
	for a, owner := range c.dedicated {
		if owner == h {
			dst = a
			break
		}
	}
	if !dst.IsValid() {
		if len(c.dedicated) >= 32 {
			c.aliasFull.Add(1)
			return netip.Addr{}
		}
		for a := privateAliases.Addr().Next(); privateAliases.Contains(a) && a.As4()[3] != 255; a = a.Next() {
			if c.dedicated[a] == "" && !c.protectedIP(a) && !c.quicConflict[a] {
				dst = a
				break
			}
		}
		if !dst.IsValid() {
			return dst
		}
		c.dedicated[dst] = h
		c.aliasAllocated.Add(1)
	}
	if c.quicOrigin[dst] != pin {
		if c.quicOrigin[dst].IsValid() {
			c.aliasRebound.Add(1)
		}
		delete(c.quicBindings, dst)
		c.quicOrigin[dst] = pin
	}
	c.quicFresh[dst] = time.Now().Add(30 * time.Second)
	return dst
}

func (c *controller) mapping(a netip.Addr) (string, netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dedicated[a], c.originForUDP(a)
}
