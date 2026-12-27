package main

import (
	"net"
	"testing"
)

func TestRoutes(t *testing.T) {
	const local = "127.0.0.1:18081"
	a := upstream{device: "tun0"}
	b := upstream{socks: "127.0.0.1:1080"}
	zero := upstream{}
	for _, p := range [][2]upstream{{a, b}, {b, a}, {b, zero}, {a, zero}, {a, {device: "tun1"}}} {
		if !validRoutes(local, "eth0", p[0], p[1]) {
			t.Fatal("valid selection rejected")
		}
	}
	for _, p := range [][2]upstream{{zero, b}, {a, a}, {b, b}, {{device: "eth0"}, zero}, {b, {socks: local}}, {{socks: "0.0.0.0:1080"}, zero}, {{device: "tun0", socks: b.socks}, zero}} {
		if validRoutes(local, "eth0", p[0], p[1]) {
			t.Fatal("ambiguous selection allowed")
		}
	}
	if bindInterface(&net.Dialer{}, "no-such-device-name") == nil {
		t.Fatal("silently accepted missing interface")
	}
}
