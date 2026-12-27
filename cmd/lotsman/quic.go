package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"example.org/lotsman/internal/netpath"
)

// Only explicit, operator-verified dedicated addresses are eligible.
// An observed collision with another name disqualifies that address.
func (c *controller) configureQUIC(cfg config) error {
	if cfg.quic == "" {
		return nil
	}
	invalid := errors.New("invalid dedicated QUIC destination")
	if !cfg.guarded || cfg.client == "" {
		return invalid
	}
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
func (c *controller) quicSet() []netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	var list []netip.Addr
	for ip, h := range c.dedicated {
		if c.excluded(h) {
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
			}
		}
		if usable {
			list = append(list, ip)
		}
	}
	return list
}
