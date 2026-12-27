package netpath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"example.org/lotsman/gate"
	"golang.org/x/net/proxy"
)

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func Hostname(h string) bool {
	return PublicName(h) && !strings.HasSuffix(h, ".ru") && !strings.HasSuffix(h, ".su")
}

func PublicName(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) < 2 || len(parts) > 6 || len(h) > 90 {
		return false
	}
	for _, l := range parts {
		if !label.MatchString(l) || strings.HasPrefix(l, "xn--") {
			return false
		}
	}
	last := parts[len(parts)-1]
	if len(last) < 2 || strings.Trim(last, "abcdefghijklmnopqrstuvwxyz") != "" {
		return false
	}
	switch last {
	case "local", "lan", "internal", "localhost", "arpa", "home", "invalid", "test", "example":
		return false
	}
	return true
}
func Loopback(s string) bool {
	a, e := netip.ParseAddrPort(s)
	return e == nil && a.Addr().Is4() && a.Addr().IsLoopback() && a.Port() > 1023
}
func Public(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func DialIP(d *net.Dialer, ip netip.Addr) gate.Dial {
	return func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
	}
}
func Alternate(socks, device string, ip netip.Addr) (gate.Dial, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	if device != "" {
		if err := Bind(d, device); err != nil {
			return nil, err
		}
		return DialIP(d, ip), nil
	}
	if !Loopback(socks) {
		return nil, errors.New("invalid local upstream")
	}
	alt, err := proxy.SOCKS5("tcp", socks, nil, d)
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
