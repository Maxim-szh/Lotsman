package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"example.org/lotsman/internal/netpath"
)

// Managed pilot is intentionally bounded to a single client and a small set
// of destinations and test source ports. Never adopt an existing table.
var invalidPilot = errors.New("invalid or conflicting pilot scope")
var ifname = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$")

func pilotRules(cfg config) (string, error) {
	client, e := netip.ParseAddr(cfg.client)
	addr, e2 := netip.ParseAddrPort(cfg.listen)
	if e != nil || e2 != nil || !addr.Addr().Is4() || !addr.Addr().IsUnspecified() || addr.Port() < 1024 || !client.Is4() || !client.IsPrivate() || !cfg.guarded || cfg.quic != "" || cfg.pilot == "" || !ifname.MatchString(cfg.ingress) || cfg.ingress == "lo" {
		return "", invalidPilot
	}
	a, b, ok := strings.Cut(cfg.sports, "-")
	low, e := strconv.ParseUint(a, 10, 16)
	high, e2 := strconv.ParseUint(b, 10, 16)
	if !ok || e != nil || e2 != nil || low < 1024 || high < low || high-low >= 16 {
		return "", invalidPilot
	}
	ips := strings.Split(cfg.destinations, ",")
	if len(ips) > 16 {
		return "", invalidPilot
	}
	for _, raw := range ips {
		ip, e := netip.ParseAddr(raw)
		if e != nil || !netpath.Public(ip) {
			return "", invalidPilot
		}
	}
	return fmt.Sprintf(`create table ip lotsman
add set ip lotsman active { type ipv4_addr; flags timeout; }
add chain ip lotsman protect { type filter hook input priority -20; policy accept; }
add rule ip lotsman protect iifname != "lo" tcp dport %d drop
add chain ip lotsman pilot { type filter hook prerouting priority -90; policy accept; }
add rule ip lotsman pilot iifname "%s" ip saddr %s ip saddr @active ip daddr { %s } meta mark 0 tcp sport %d-%d tcp dport 443 counter tproxy to :%d meta mark set 0x4c53 accept
`, addr.Port(), cfg.ingress, client, strings.Join(ips, ", "), low, high, addr.Port()), nil
}

type runner func(input, bin string, args ...string) (string, error)

func runNetwork(input, bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.Output()
	return string(out), err
}

func installPilot(cfg config, run runner) (func() error, error) {
	rules, err := pilotRules(cfg)
	if err != nil {
		return nil, err
	}
	policy, e := run("", "ip", "-4", "rule", "show")
	if e != nil || regexp.MustCompile("(?m)^104:|lookup 19571|0x4c53").MatchString(policy) {
		return nil, invalidPilot
	}
	routes, e := run("", "ip", "-4", "route", "show", "table", "all")
	if e != nil || strings.Contains(routes, "table 19571") {
		return nil, invalidPilot
	}
	if _, err = run(rules, "nft", "-c", "-f", "-"); err != nil {
		return nil, err
	}
	if _, err = run(rules, "nft", "-f", "-"); err != nil {
		return nil, err
	}
	route := []string{"local", "0.0.0.0/0", "dev", "lo", "table", "19571"}
	rule := []string{"priority", "104", "from", cfg.client + "/32", "iif", cfg.ingress, "fwmark", "0x4c53", "lookup", "19571"}
	change := func(kind, op string, fields []string) error {
		_, e := run("", "ip", append([]string{"-4", kind, op}, fields...)...)
		return e
	}
	haveRoute, haveRule := false, false
	undo := func() error {
		var e error
		if haveRule {
			e = change("rule", "del", rule)
		}
		if haveRoute {
			e = errors.Join(e, change("route", "del", route))
		}
		_, last := run("", "nft", "delete", "table", "ip", "lotsman")
		return errors.Join(e, last)
	}
	if err = change("route", "add", route); err != nil {
		return nil, errors.Join(err, undo())
	}
	haveRoute = true
	if err = change("rule", "add", rule); err != nil {
		return nil, errors.Join(err, undo())
	}
	haveRule = true
	return undo, nil
}
