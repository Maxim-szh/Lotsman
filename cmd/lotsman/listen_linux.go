package main

import (
	"context"
	"golang.org/x/net/netutil"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"syscall"
)

func (c *controller) transparent(ctx context.Context, cfg config) error {

	ln, err := listenTransparent(cfg.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	if cfg.guarded {
		var targets func() []netip.Addr
		if len(c.dedicated) > 0 {
			targets = c.quicSet
		}
		stop, err := keepTargets(ctx, netip.MustParseAddr(cfg.client), targets)
		if err != nil {
			return err
		}
		defer stop()
	}
	context.AfterFunc(ctx, func() { ln.Close() })
	err = c.accept(ln, netip.MustParseAddr(cfg.client))
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (c *controller) accept(ln net.Listener, allowed netip.Addr) error {
	limited := netutil.LimitListener(ln, 32)
	for {
		conn, err := limited.Accept()
		if err != nil {
			return err
		}
		src := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		dst := conn.LocalAddr().(*net.TCPAddr).AddrPort()
		if src != allowed || dst.Port() != 443 {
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
