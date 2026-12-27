package main

import (
	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"net/netip"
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
func (u upstream) dial(ip netip.Addr) (gate.Dial, error) {
	return netpath.Alternate(u.socks, u.device, ip)
}
