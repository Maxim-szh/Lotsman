// A loopback-only experiment for one explicitly approved HTTPS authority.
// No automatic interception, DNS rewriting, system proxy or WAN listener.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/relay"
)

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func hostname(h string) bool {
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
	case "ru", "su", "local", "lan", "internal", "localhost", "arpa", "home", "invalid", "test", "example":
		return false
	}
	return true
}
func loopback(s string) bool {
	a, e := netip.ParseAddrPort(s)
	return e == nil && a.Addr().Is4() && a.Addr().IsLoopback() && a.Port() > 1023
}
func public(ip netip.Addr) bool {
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
func probe(ctx context.Context, h string, dial gate.Dial) (bool, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	c, err := dial(ctx)
	if err != nil {
		return false, false
	}
	defer c.Close()
	err = tls.Client(c, &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}).HandshakeContext(ctx)
	return err == nil, errors.Is(err, syscall.ECONNRESET)
}

// Removing or changing the operator-approved target disables new connections.
func permitted(path, host, ip string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 160 {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, 161))
	return err == nil && strings.TrimSpace(string(b)) == host+" "+ip
}
func main() {
	permit := flag.String("permit", "", "read-only exact target approval file")
	listen := flag.String("listen", "127.0.0.1:18081", "loopback HTTP CONNECT endpoint")
	host := flag.String("host", "", "one approved hostname")
	pin := flag.String("ipv4", "", "one previously verified public IPv4 for the direct path")
	socks := flag.String("socks", "", "loopback SOCKS5 upstream, no credentials")
	backup := flag.String("backup-socks", "", "optional second loopback SOCKS5 upstream")
	first := flag.String("control-a", "", "first independent HTTPS control hostname")
	second := flag.String("control-b", "", "second independent HTTPS control hostname")
	vpn := flag.String("vpn-interface", "", "Linux interface for the alternate path")
	backupVPN := flag.String("backup-interface", "", "optional second Linux interface")
	primaryDevice := flag.String("direct-interface", "", "Linux interface for direct TCP and controls")
	flag.Parse()
	primary := upstream{*socks, *vpn}
	secondary := upstream{*backup, *backupVPN}
	base := &net.Dialer{Timeout: 3 * time.Second}
	ip, err := netip.ParseAddr(*pin)
	if !validRoutes(*listen, *primaryDevice, primary, secondary) || bindInterface(base, *primaryDevice) != nil || err != nil || !public(ip) || !hostname(*host) || !hostname(*first) || !hostname(*second) || *host == *first || *host == *second || *first == *second || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Check target, control hosts, verified IPv4 and transport selection.")
		os.Exit(2)
	}
	// Only accept a single public address. Never choose an arbitrary CDN endpoint.
	allowed := func() bool { return permitted(*permit, *host, *pin) }
	if !allowed() {
		fmt.Fprintln(os.Stderr, "Missing target approval.")
		os.Exit(2)
	}
	check := func(ctx context.Context) bool {
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", *host)
		return e == nil && len(ips) == 1 && ips[0].Unmap() == ip
	}
	paths := &routes{test: func(ctx context.Context, d gate.Dial) bool {
		if !allowed() || !check(ctx) {
			return false
		}
		ok, _ := probe(ctx, *host, d)
		return ok
	}}
	for _, u := range []upstream{primary, secondary} {
		if u == (upstream{}) {
			continue
		}
		d, err := u.dial(ip)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Cannot configure alternate transport.")
			os.Exit(2)
		}
		paths.dial = append(paths.dial, d)
	}
	control := func(h string) func(context.Context) bool {
		return func(ctx context.Context) bool {
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", h)
			if e != nil || len(ips) == 0 || !public(ips[0].Unmap()) {
				return false
			}
			success, _ := probe(ctx, h, dialIP(base, ips[0].Unmap()))
			return success
		}
	}
	tests := gate.Probes{
		Direct: func(ctx context.Context) gate.Failure {
			if !allowed() || !check(ctx) {
				return gate.Inconclusive
			}
			_, reset := probe(ctx, *host, dialIP(base, ip))
			if reset {
				return gate.EarlyReset
			}
			return gate.Inconclusive
		},
		Alternate: paths.verify,
		Controls:  [2]func(context.Context) bool{control(*first), control(*second)},
	}
	checked := func(d gate.Dial) gate.Dial {
		return func(ctx context.Context) (net.Conn, error) {
			if !allowed() || !check(ctx) {
				return nil, gate.ErrKeep
			}
			return d(ctx)
		}
	}
	app, err := relay.New(relay.Target{Name: *host, Allowed: allowed, Direct: checked(dialIP(base, ip)), Alternate: checked(paths.open), Probes: tests})
	if err != nil {
		os.Exit(2)
	}
	srv := http.Server{Addr: *listen, Handler: app, ReadHeaderTimeout: 4 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	if srv.ListenAndServe() != nil {
		fmt.Fprintln(os.Stderr, "Local listener stopped.")
		os.Exit(1)
	}
}
