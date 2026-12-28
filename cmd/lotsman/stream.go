package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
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

func (c *controller) stream(client net.Conn, dst netip.AddrPort) {
	defer client.Close()
	if dst.Port() != 443 || !netpath.Public(dst.Addr()) {
		return
	}
	name, reader := hello(client)
	c.noteDestination(name, dst.Addr())
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	inspect := !c.excluded(name)
	open := c.bypassDial(c.direct(dst.Addr()), name == "", inspect)
	if inspect {
		ips := c.resolve(ctx, name)
		// Without a DNS match retain only the original destination.
		for _, ip := range ips {
			if ip == dst.Addr() {
				r, err := c.target(name, ips, ip)
				if err != nil {
					return
				}
				open = r.Open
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
