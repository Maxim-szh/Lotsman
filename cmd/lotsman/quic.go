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

// Only explicit, operator-verified dedicated addresses are eligible.
// An observed collision with another name disqualifies that address.
func (c *controller) configureQUIC(cfg config) error {
	if cfg.detect && (cfg.quic == "" || cfg.ingress != "") {
		return errors.New("QUIC detection needs dedicated static targets")
	}
	c.detect = cfg.detect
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
	for _, pair := range strings.Split(cfg.quic, ",") {
		h, raw, ok := strings.Cut(pair, "=")
		ip, err := netip.ParseAddr(raw)
		if !ok || err != nil || !netpath.Public(ip) || c.excluded(h) || c.dedicated[ip] != "" || len(c.dedicated) >= 32 {
			return invalid
		}
		c.dedicated[ip] = h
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
	if !slices.Contains(c.quicSetLocked(), ip) {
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
	for ip, h := range c.dedicated {
		if c.protectedIP(ip) || c.excluded(h) || c.quicConflict[ip] || !time.Now().Before(c.quicFresh[ip]) {
			continue
		}
		e := c.stats.get(h)
		if e.Expires <= time.Now().Unix() || e.Confirmed == "" {
			continue
		}
		usable := false
		for key, r := range c.cache {
			fields := strings.Split(key, "|")
			if len(fields) < 3 || !slices.Contains(fields[2:], ip.String()) {
				continue
			}
			if fields[0] != h {
				usable = false
				break
			}
			if fields[1] == ip.String() && r.BackupActive() && e.Confirmed == keyOf(c.routeScope+"|"+key) {
				usable = true
				if len(c.extra) > 0 {
					b := c.quicBindings[ip]
					usable = b.owner == r && b.selected != nil
					if usable {
						idx := b.selected()
						usable = idx >= 0 && idx <= len(c.extra)
					}
				}
			}
		}
		if usable {
			list = append(list, ip)
		}
	}
	return list
}

// A dedicated address must have a recent DNS match. Conflicting visible
// names disable fallback for that IP for the lifetime of this controller.
func (c *controller) noteDNS(h string, ips []netip.Addr) {
	if len(c.dedicated) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for ip, owner := range c.dedicated {
		match := slices.Contains(ips, ip)
		if owner != h {
			if match {
				c.quicConflict[ip] = true
			}
			continue
		}
		if match {
			c.quicFresh[ip] = time.Now().Add(30 * time.Second)
		} else {
			delete(c.quicFresh, ip)
		}
	}
}
func (c *controller) noteDestination(h string, ip netip.Addr) {
	if owner, found := c.dedicated[ip]; found && owner != h {
		c.mu.Lock()
		c.quicConflict[ip] = true
		c.mu.Unlock()
	}
}
