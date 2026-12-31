package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
)

// A synthetic destination belongs to one name. The public origin is
// never added to the interception set for such a mapping.
var aliasPrefix = netip.MustParsePrefix("198.19.255.0/24")

func (c *controller) originForUDP(dst netip.Addr) netip.Addr {
	if ip, ok := c.quicOrigin[dst]; ok {
		return ip
	}
	return dst
}
func (c *controller) udpKey(h string, pin netip.Addr) netip.Addr {
	if c.dedicated[pin] == h {
		return pin
	}
	for alias, origin := range c.quicOrigin {
		if origin == pin && c.dedicated[alias] == h {
			return alias
		}
	}
	return netip.Addr{}
}

// Only explicit, operator-verified dedicated addresses are eligible.
// An observed collision with another name disqualifies that address.
func (c *controller) configureQUIC(cfg config) error {
	if cfg.aliasDNS != "" && (!netpath.Loopback(cfg.aliasDNS) || !cfg.relayUDP || cfg.lookupDNS == cfg.aliasDNS) {
		return errors.New("invalid alias DNS listener")
	}
	if cfg.detect && (cfg.quic == "" || cfg.ingress != "") {
		return errors.New("QUIC detection needs dedicated static targets")
	}
	c.detect = cfg.detect
	c.dynamicAliases = cfg.aliasPlanPath != ""
	if cfg.relayUDP && (cfg.quic == "" || cfg.ingress != "" || cfg.listen != "0.0.0.0:18082") {
		return errors.New("UDP relay requires dedicated targets on the static template")
	}
	if cfg.quic == "" {
		return nil
	}
	invalid := errors.New("invalid dedicated QUIC destination")
	if !cfg.guarded || cfg.client == "" {
		return invalid
	}
	c.quicBindings = make(map[netip.Addr]quicBinding)
	c.quicFresh = make(map[netip.Addr]time.Time)
	c.quicConflict = make(map[netip.Addr]bool)
	c.dedicated = make(map[netip.Addr]string)
	c.quicOrigin = make(map[netip.Addr]netip.Addr)
	for _, pair := range strings.Split(cfg.quic, ",") {
		h, raw, ok := strings.Cut(pair, "=")
		target, origin, shared := strings.Cut(raw, "@")
		ip, err := netip.ParseAddr(target)
		if shared {
			real, e := netip.ParseAddr(origin)
			if !cfg.relayUDP || cfg.detect || e != nil || !netpath.Public(real) || !(aliasPrefix.Contains(ip) || (cfg.aliasPlanPath != "" && privateAliases.Contains(ip))) || ip.As4()[3] == 0 || ip.As4()[3] == 255 || c.udpKey(h, real).IsValid() {
				return invalid
			}
			for other := range c.quicOrigin {
				if c.dedicated[other] == h {
					return invalid
				}
			}
			c.quicOrigin[ip] = real
		}
		if !ok || err != nil || (!shared && !netpath.Public(ip)) || c.excluded(h) || c.dedicated[ip] != "" || len(c.dedicated) >= 32 {
			return invalid
		}
		c.dedicated[ip] = h
	}
	if cfg.aliasDNS != "" && len(c.quicOrigin) == 0 {
		return invalid
	}
	for _, real := range c.quicOrigin {
		if c.dedicated[real] != "" {
			return invalid
		}
	}
	return nil
}

type quicBinding struct {
	owner    *relay.Relay
	selected func() int
}

// The binding belongs to a specific confirmed relay, never just an IP.
func (c *controller) udpEndpoint(ip netip.Addr, primary string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.eligibleLocked(ip) {
		return "", false
	}
	if len(c.extra) == 0 {
		return primary, true
	}
	i := c.quicBindings[ip].selected()
	if i == 0 {
		return primary, true
	}
	if i < 1 || i > len(c.extra) {
		return "", false
	}
	return c.extra[i-1], true
}

func (c *controller) quicSet() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.quicSetLocked()
}
func (c *controller) quicSetLocked() []netip.Addr {
	var list []netip.Addr
	for ip := range c.dedicated {
		if c.eligibleLocked(ip) {
			list = append(list, ip)
		}
	}
	return list
}

// Caller holds mu. Evaluate only the requested destination. A shared
// public address must never inherit a dedicated destination's lease.
func (c *controller) eligibleLocked(ip netip.Addr) bool {
	h, ok := c.dedicated[ip]
	if !ok {
		return false
	}
	origin := c.originForUDP(ip)
	now := time.Now()
	if c.protectedIP(origin) || c.protectedIP(ip) || c.excluded(h) || c.quicConflict[ip] || !now.Before(c.quicFresh[ip]) {
		return false
	}
	manual := origin != ip && c.manual[h]
	var confirmed string
	if !manual {
		e := c.stats.get(h)
		if e.Expires <= now.Unix() || e.Confirmed == "" {
			return false
		}
		confirmed = e.Confirmed
	}
	addr := origin.String()
	usable := false
	for key, r := range c.cache {
		host, rest, ok := strings.Cut(key, "|")
		if !ok || host != h && origin != ip {
			continue
		}
		pin, addresses, ok := strings.Cut(rest, "|")
		if !ok {
			continue
		}
		found := false
		for a := range strings.SplitSeq(addresses, "|") {
			if a == addr {
				found = true
				break
			}
		}
		if !found {
			continue
		}
		if host != h {
			return false
		}
		if pin != addr || !r.BackupActive() || (!manual && confirmed != keyOf(c.routeScope+"|"+key)) {
			continue
		}
		binding := c.quicBindings[ip]
		if manual && binding.owner != r {
			continue
		}
		if len(c.extra) > 0 {
			if binding.owner != r || binding.selected == nil {
				continue
			}
			if idx := binding.selected(); idx < 0 || idx > len(c.extra) {
				continue
			}
		}
		usable = true
		if origin != ip {
			return true
		}
	}
	return usable
}

// A dedicated address must have a recent DNS match. Conflicting visible
// names disable fallback for that IP for the lifetime of this controller.
func (c *controller) noteDNS(h string, ips []netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for ip, owner := range c.dedicated {
		origin := c.originForUDP(ip)
		match := slices.Contains(ips, origin)
		if owner != h {
			if match && origin == ip {
				c.quicConflict[ip] = true
			}
			continue
		}
		if match {
			c.quicFresh[ip] = time.Now().Add(30 * time.Second)
		} else {
			if _, ok := c.quicFresh[ip]; ok && ip != origin {
				c.aliasWithdrawn.Add(1)
			}
			delete(c.quicFresh, ip)
		}
	}
}
func (c *controller) noteDestination(h string, ip netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if owner, found := c.dedicated[ip]; found && owner != h {
		c.quicConflict[ip] = true
	}
}
