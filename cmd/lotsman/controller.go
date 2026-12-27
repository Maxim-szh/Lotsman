package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
)

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)
type checkFunc func(context.Context, string, gate.Dial) (bool, gate.Failure)
type controller struct {
	controls          [2]string
	exclude           []string
	lookup            lookupFunc
	direct, alternate func(netip.Addr) gate.Dial
	check             checkFunc
	mu                sync.Mutex
	cache             map[string]*relay.Relay
	queue             []string
}

func (c *controller) excluded(h string) bool {
	if !netpath.Hostname(h) || slices.Contains(c.controls[:], h) {
		return true
	}
	for _, suffix := range c.exclude {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func (c *controller) resolve(ctx context.Context, h string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	ips, err := c.lookup(ctx, "ip4", h+".")
	if err != nil || len(ips) > 8 {
		return nil
	}
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !netpath.Public(ips[i]) {
			return nil
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return slices.Compact(ips)
}

// TLS probes carry no client data and never issue an application request.
func checkTLS(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	conn, err := d(ctx)
	if err != nil {
		var ne net.Error
		if ctx.Err() == nil && errors.As(err, &ne) && ne.Timeout() {
			return false, gate.ConnectTimeout
		}
		if errors.Is(err, syscall.ECONNRESET) {
			return false, gate.EarlyReset
		}
		return false, gate.Inconclusive
	}
	defer conn.Close()
	err = tls.Client(conn, &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}).HandshakeContext(ctx)
	if errors.Is(err, syscall.ECONNRESET) {
		return false, gate.EarlyReset
	}
	return err == nil, gate.Inconclusive
}

func (c *controller) control(h string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		ips := c.resolve(ctx, h)
		if len(ips) == 0 {
			return false
		}
		ok, _ := c.check(ctx, h, c.direct(ips[0]))
		return ok
	}
}

func (c *controller) target(h string, ips []netip.Addr, pin netip.Addr) (*relay.Relay, error) {
	// A changed DNS set or destination starts a fresh decision.
	key := h + "|" + pin.String()
	for _, ip := range ips {
		key += "|" + ip.String()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.cache[key]; r != nil {
		return r, nil
	}
	direct := func(ctx context.Context) gate.Failure {
		results := make(chan gate.Failure, len(ips))
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		for _, ip := range ips {
			go func() { _, f := c.check(ctx, h, c.direct(ip)); results <- f }()
		}
		var first gate.Failure
		for i := range ips {
			f := <-results
			if f == gate.Inconclusive || i > 0 && f != first {
				return gate.Inconclusive
			}
			first = f
		}
		return first
	}
	alt := c.alternate(pin)
	same := func(ctx context.Context) bool { return slices.Equal(ips, c.resolve(ctx, h)) }
	r, err := relay.New(relay.Target{Name: h, Allowed: func() bool { return !c.excluded(h) }, Direct: c.direct(pin),
		Alternate: func(ctx context.Context) (net.Conn, error) {
			if !same(ctx) {
				return nil, gate.ErrKeep
			}
			return alt(ctx)
		},
		Probes: gate.Probes{Direct: direct, Controls: [2]func(context.Context) bool{c.control(c.controls[0]), c.control(c.controls[1])},
			Alternate: func(ctx context.Context) bool {
				if !same(ctx) {
					return false
				}
				ok, _ := c.check(ctx, h, alt)
				return ok
			}}})
	if err != nil {
		return nil, err
	}
	if len(c.queue) >= 256 {
		delete(c.cache, c.queue[0])
		c.queue = c.queue[1:]
	}
	if c.cache == nil {
		c.cache = make(map[string]*relay.Relay)
	}
	c.queue = append(c.queue, key)
	c.cache[key] = r
	return r, nil
}
