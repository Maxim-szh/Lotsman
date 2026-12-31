package main

import (
	"context"
	"errors"
	"golang.org/x/net/netutil"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"slices"
	"syscall"
)

func (c *controller) transparent(ctx context.Context, cfg config) (result error) {
	clients, e := cfg.clients()
	if e != nil {
		return e
	}
	if cfg.ingress != "" {
		undo, err := installPilot(cfg, runNetwork)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, undo()) }()
	}

	ln, err := listenTransparent(cfg.listen)
	if err != nil {
		return err
	}
	ln = netutil.LimitListener(ln, 32)
	defer ln.Close()
	if cfg.guarded {
		var targets func() []netip.Addr
		if len(c.dedicated) > 0 {
			targets = c.quicSet
		}
		lost := func() { ln.Close() }
		if cfg.detect {
			stopWatch, e := c.discoverQUIC(ctx)
			if e != nil {
				return e
			}
			defer stopWatch()
		}
		if cfg.relayUDP {
			closeUDP, e := c.startUDP(ctx, cfg, lost)
			if e != nil {
				return e
			}
			defer closeUDP()
		}
		if cfg.aliasDNS != "" {
			closeDNS, err := c.serveAliasDNS(cfg.aliasDNS, lost)
			if err != nil {
				return err
			}
			defer closeDNS()
			refresh, cancel := context.WithCancel(ctx)
			defer cancel()
			go c.refreshAliases(refresh)
		}
		stop, err := maintainPublishedLease(ctx, clients[0], targets, lost, cfg.relayUDP, c.publishAliases, clients[1:]...)
		if err != nil {
			return err
		}
		defer stop()
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	err = c.accept(ln, clients...)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (c *controller) accept(ln net.Listener, allowed ...netip.Addr) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		src := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		dst := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		if !slices.Contains(allowed, src) || dst.Port() != 443 {
			conn.Close()
			continue
		}
		go c.stream(conn, dst)
	}
}

func listenTransparent(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var e error
		if err := raw.Control(func(fd uintptr) { e = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1) }); err != nil {
			return err
		}
		return e
	}}
	return lc.Listen(context.Background(), "tcp4", addr)
}
