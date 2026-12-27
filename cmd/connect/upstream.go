package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"example.org/lotsman/gate"
	"golang.org/x/net/proxy"
)

type upstream struct{ socks, device string }

func validRoutes(listen, direct string, primary, backup upstream) bool {
	if !loopback(listen) || primary == (upstream{}) || primary == backup {
		return false
	}
	for _, u := range []upstream{primary, backup} {
		if u.socks != "" && (u.device != "" || !loopback(u.socks) || u.socks == listen) {
			return false
		}
		if u.device != "" && u.device == direct {
			return false
		}
	}
	return true
}
func dialIP(d *net.Dialer, ip netip.Addr) gate.Dial {
	return func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
	}
}
func (u upstream) dial(ip netip.Addr) (gate.Dial, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if u.device != "" {
		if err := bindInterface(d, u.device); err != nil {
			return nil, err
		}
		return dialIP(d, ip), nil
	}
	if !loopback(u.socks) {
		return nil, errors.New("invalid local upstream")
	}
	alt, err := proxy.SOCKS5("tcp", u.socks, nil, d)
	if err != nil {
		return nil, err
	}
	cd, ok := alt.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("SOCKS5 dialer does not support cancellation")
	}
	return func(ctx context.Context) (net.Conn, error) {
		return cd.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
	}, nil
}
