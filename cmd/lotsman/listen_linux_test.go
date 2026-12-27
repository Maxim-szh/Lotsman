package main

import (
	"example.org/lotsman/internal/netpath"
	"net"
	"os"
	"testing"
)

func TestTransparentSocket(t *testing.T) {
	if os.Getenv("LOTSMAN_SOCKET_TEST") != "1" {
		t.Skip("requires IP_TRANSPARENT capability")
	}
	ln, err := listenTransparent("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := &net.Dialer{}
	if err = netpath.Bind(d, "lo"); err != nil {
		t.Fatal(err)
	}
	c, err := d.DialContext(t.Context(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	peer.Close()
}
