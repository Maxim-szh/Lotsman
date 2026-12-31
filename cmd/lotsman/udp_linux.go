package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"example.org/lotsman/internal/netpath"
	"golang.org/x/sys/unix"
)

func transparentUDP(ctx context.Context, addr string, original bool) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			if err == nil && original {
				err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
			}
		}); e != nil {
			return e
		}
		return err
	}}
	p, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	return p.(*net.UDPConn), nil
}
func originalUDP(oob []byte) netip.AddrPort {
	msgs, e := unix.ParseSocketControlMessage(oob)
	if e == nil {
		for i := range msgs {
			a, err := unix.ParseOrigDstAddr(&msgs[i])
			if v, ok := a.(*unix.SockaddrInet4); err == nil && ok && v.Port == 443 {
				return netip.AddrPortFrom(netip.AddrFrom4(v.Addr), 443)
			}
		}
	}
	return netip.AddrPort{}
}

type udpTuple struct{ client, dest netip.AddrPort }
type udpInput struct {
	k udpTuple
	b []byte
}
type packetLink interface {
	Send([]byte) error
	Receive([]byte) ([]byte, error)
	Close()
}

// An established QUIC connection cannot silently move to another SOCKS exit.
type pinnedUDP struct {
	packetLink
	endpoint, primary string
	origin            netip.Addr
}

func (p pinnedUDP) valid(c *controller, dst netip.Addr) bool {
	endpoint, ok := c.udpEndpoint(dst, p.primary)
	_, origin := c.mapping(dst)
	return ok && origin == p.origin && endpoint == p.endpoint
}

type udpOpen func(context.Context, netip.Addr) (packetLink, error)

// A single dispatcher owns both maps. At most 16 client tuples can
// allocate a relay. Response sockets are shared per original destination.
func (c *controller) serveUDP(ctx context.Context, ln *net.UDPConn, clients []netip.Addr, open udpOpen) error {
	ctx, cancel := context.WithCancel(ctx)
	incoming := make(chan udpInput, 32)
	fail := make(chan error, 1)
	ended := make(chan udpTuple, 16)
	flows := map[udpTuple]chan []byte{}
	replies := map[netip.AddrPort]*net.UDPConn{}
	defer func() {
		cancel()
		ln.Close()
		for _, s := range replies {
			s.Close()
		}
	}()
	go func() {
		b, oob := make([]byte, 8192), make([]byte, 128)
		for {
			n, m, flags, src, e := ln.ReadMsgUDPAddrPort(b, oob)
			if e != nil {
				fail <- e
				return
			}
			if !slices.Contains(clients, src.Addr()) || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n == 0 {
				continue
			}
			dst := originalUDP(oob[:m])
			if owner, _ := c.mapping(dst.Addr()); owner == "" || !dst.IsValid() {
				continue
			}
			select {
			case incoming <- udpInput{udpTuple{src, dst}, slices.Clone(b[:n])}:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-fail:
			return e
		case k := <-ended:
			delete(flows, k)
		case pkt := <-incoming:
			k := pkt.k
			q := flows[k]
			if q == nil {
				if len(flows) >= 16 || !initialQUIC(pkt.b) || !slices.Contains(c.quicSet(), k.dest.Addr()) {
					c.udpDrops.Add(1)
					continue
				}
				response := replies[k.dest]
				if response == nil {
					var err error
					response, err = transparentUDP(ctx, k.dest.String(), false)
					if err != nil {
						c.udpBindErr.Add(1)
						c.udpErrors.Add(1)
						continue
					}
					replies[k.dest] = response
				}
				q = make(chan []byte, 16)
				flows[k] = q
				go func() {
					if err := c.udpSession(ctx, k, q, response, open); err != nil && ctx.Err() == nil {
						c.udpErrors.Add(1)
					}
					select {
					case ended <- k:
					case <-ctx.Done():
					}
				}()
			}
			select {
			case q <- pkt.b:
			default:
				c.udpDrops.Add(1)
			}
		}
	}
}

func (c *controller) udpSession(ctx context.Context, k udpTuple, q <-chan []byte, response interface {
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}, open udpOpen) error {
	dst := k.dest.Addr()
	link, err := open(ctx, dst)
	if err != nil {
		if ctx.Err() == nil {
			c.udpOpenErr.Add(1)
		}
		return err
	}

	c.udpSessions.Add(1)
	type failure struct {
		err    error
		client bool
	}
	readErr := make(chan failure, 1)
	activity := make(chan struct{}, 1)
	done := make(chan struct{})
	defer func() { link.Close(); <-done }()
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			b, e := link.Receive(buf)
			if e != nil {
				readErr <- failure{e, false}
				return
			}
			if _, e = response.WriteToUDPAddrPort(b, k.client); e != nil {
				readErr <- failure{e, true}
				return
			}
			c.udpReceived.Add(1)
			select {
			case activity <- struct{}{}:
			default:
			}
		}
	}()
	// Retransmitted Initial packets must not extend an unanswered session.
	answered := false
	lastTraffic := time.Now()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	refresh := time.NewTicker(15 * time.Second)
	defer refresh.Stop()
	policy := time.NewTicker(time.Second)
	defer policy.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			// A reply already queued when the timer fires takes precedence.
			select {
			case <-activity:
				answered = true
				timer.Reset(45 * time.Second)
				continue
			default:
			}
			if !answered && ctx.Err() == nil {
				c.udpUnanswered.Add(1)
			}
			return nil
		case e := <-readErr:
			if ctx.Err() == nil {
				if errors.Is(e.err, netpath.ErrControlEOF) {
					c.udpControlEOF.Add(1)
					if answered && time.Since(lastTraffic) >= 10*time.Second && len(q) == 0 && len(activity) == 0 {
						c.udpIdleEOF.Add(1)
						return nil
					}
				}
				if answered {
					c.udpPostReply.Add(1)
				}
				if errors.Is(e.err, syscall.ECONNREFUSED) {
					c.udpRefused.Add(1)
				}
				if netpath.InvalidDatagram(e.err) {
					c.udpMalformed.Add(1)
				}
				if e.client {
					c.udpClientErr.Add(1)
				} else {
					c.udpReceiveErr.Add(1)
				}
			}
			return e.err
		case <-activity:
			lastTraffic = time.Now()
			answered = true
			timer.Reset(45 * time.Second)
		case <-policy.C:
			if p, ok := link.(pinnedUDP); ok {
				if !p.valid(c, dst) {
					return nil
				}
			} else if !slices.Contains(c.quicSet(), dst) {
				return nil
			}
		case <-refresh.C:
			owner, real := c.mapping(dst)
			if !slices.Contains(c.resolve(ctx, owner), real) {
				if ctx.Err() == nil {
					c.udpRefreshErr.Add(1)
				}
				return errors.New("UDP destination changed")
			}
		case b := <-q:
			if e := link.Send(b); e != nil {
				if ctx.Err() == nil {
					c.udpSendErr.Add(1)
				}
				return e
			}
			lastTraffic = time.Now()
			c.udpSent.Add(1)
			if answered {
				timer.Reset(45 * time.Second)
			}
		}
	}
}

func (c *controller) startUDP(ctx context.Context, cfg config, lost func()) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	clients, e := cfg.clients()
	if e != nil {
		cancel()
		return nil, e
	}
	ln, e := transparentUDP(ctx, cfg.listen, true)
	if e != nil {
		cancel()
		return nil, e
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if e := c.serveUDP(ctx, ln, clients, func(ctx context.Context, ip netip.Addr) (packetLink, error) {
			endpoint, ok := c.udpEndpoint(ip, cfg.socks)
			if !ok {
				return nil, errors.New("UDP route no longer confirmed")
			}
			_, origin := c.mapping(ip)
			l, err := netpath.AlternateUDP(ctx, endpoint, cfg.device, origin)
			if err != nil {
				return nil, err
			}
			p := pinnedUDP{l, endpoint, cfg.socks, origin}
			if !p.valid(c, ip) {
				l.Close()
				return nil, errors.New("UDP exit changed during setup")
			}
			return p, nil
		}); e != nil && ctx.Err() == nil {
			lost()
		}
	}()
	return func() { cancel(); <-done }, nil
}
