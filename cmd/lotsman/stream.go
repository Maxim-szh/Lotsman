package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
)

// Read just enough to identify a TLS ClientHello. Never send a TLS record
// to the client or allow the parser to finish a handshake.
type peek struct {
	net.Conn
	reader io.Reader
}

func (p peek) Read(b []byte) (int, error) { return p.reader.Read(b) }
func (p peek) Write([]byte) (int, error)  { return 0, io.ErrClosedPipe }
func hello(client net.Conn) (string, io.Reader) {
	var buf bytes.Buffer
	var name string
	p := peek{client, io.TeeReader(io.LimitReader(client, 16384), &buf)}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer client.SetReadDeadline(time.Time{})
	_ = tls.Server(p, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(info.ServerName)
		return nil, errors.New("stop after hello")
	}}).Handshake()
	return name, io.MultiReader(&buf, client)
}

// Count direct decisions without creating history records for excluded
// traffic, missing SNI or destinations that could not be verified.
func (c *controller) bypassDial(dial gate.Dial, missing, mismatch bool) gate.Dial {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := dial(ctx)
		c.stats.Lock()
		defer c.stats.Unlock()
		n := &c.stats.total
		if err != nil {
			n.Failed++
			return conn, err
		}
		n.Direct++
		switch {
		case missing:
			n.DirectNoName++
		case mismatch:
			n.DirectDNSMismatch++
		default:
			n.DirectExcluded++
		}
		return conn, nil
	}
}

// Never add an unverified destination to a CDN answer. A second lookup
// can recover a rotating answer, but cannot override a protected address.
func (c *controller) resolveDestination(ctx context.Context, h string, pin netip.Addr) []netip.Addr {
	if c.excluded(h) || c.protectedIP(pin) || !netpath.Public(pin) {
		return nil
	}
	ips := c.resolve(ctx, h)
	if len(ips) == 0 || slices.Contains(ips, pin) {
		return ips
	}
	retry, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	fresh := c.resolve(retry, h)
	if !slices.Contains(fresh, pin) || c.excluded(h) || c.protectedIP(pin) {
		return nil
	}
	c.stats.Lock()
	c.stats.total.DNSRecovered++
	c.stats.Unlock()
	return fresh
}

// On a DNS veto re-evaluate a changed public set once, using the same
// client deadline and the same pinned IP. No client data has been sent.
func (c *controller) openPinned(ctx context.Context, h string, pin netip.Addr, ips []netip.Addr, r *relay.Relay) (net.Conn, error) {
	var changed atomic.Bool
	check := context.WithValue(ctx, rotationKey{}, &changed)
	if err := r.Prepare(check); err != nil {
		return nil, err
	}
	if changed.Load() && !r.BackupActive() && ctx.Err() == nil {
		fresh := c.resolveDestination(ctx, h, pin)
		if slices.Contains(fresh, pin) && !slices.Equal(fresh, ips) {
			replacement, err := c.target(h, fresh, pin)
			if err != nil {
				return nil, err
			}
			if replacement != r {
				c.stats.Lock()
				c.stats.total.DNSRechecks++
				c.stats.Unlock()
				return replacement.Open(ctx)
			}
		}
		return c.bypassDial(c.direct(pin), false, true)(ctx)
	}
	return r.Open(ctx)
}

func (c *controller) stream(client net.Conn, dst netip.AddrPort) {
	defer client.Close()
	_, origin := c.mapping(dst.Addr())
	alias := origin != dst.Addr()
	if dst.Port() != 443 || (!alias && !netpath.Public(dst.Addr())) {
		return
	}
	name, reader := hello(client)
	c.noteDestination(name, dst.Addr())
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	if alias {
		if !c.aliasValid(name, dst.Addr()) {
			return
		}
		real := origin
		if !slices.Contains(c.resolve(ctx, name), real) || !c.aliasValid(name, dst.Addr()) {
			return
		}
		dst = netip.AddrPortFrom(real, 443)
	}
	inspect := !c.excluded(name) && !c.protectedIP(dst.Addr())
	open := c.bypassDial(c.direct(dst.Addr()), name == "", inspect)
	if inspect {
		ips := c.resolveDestination(ctx, name, dst.Addr())
		// Without a DNS match retain only the original destination.
		for _, ip := range ips {
			if ip == dst.Addr() {
				r, err := c.target(name, ips, ip)
				if err != nil {
					return
				}
				open = func(ctx context.Context) (net.Conn, error) { return c.openPinned(ctx, name, ip, ips, r) }
				ctx = context.WithValue(ctx, foregroundKey{}, true)
				if c.current().Profile == "fast" {
					ctx = context.WithValue(ctx, pendingKey{}, &pendingTCP{pin: ip})
				}
				break
			}
		}
	}
	upstream, err := open(ctx)
	if err != nil {
		return
	}
	defer upstream.Close()
	deadline := time.Now().Add(2 * time.Minute)
	client.SetDeadline(deadline)
	upstream.SetDeadline(deadline)
	relay.Bridge(client, upstream, reader)
}
