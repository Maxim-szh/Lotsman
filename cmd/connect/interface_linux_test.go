package main

import (
	"golang.org/x/sys/unix"
	"net"
	"testing"
	"time"
)

func TestDeviceBinding(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := net.Dialer{Timeout: time.Second}
	if err = bindInterface(&d, "lo"); err != nil {
		t.Fatal(err)
	}
	c, err := d.DialContext(t.Context(), "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var device string
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		device, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	})
	if err != nil || sockErr != nil || device != "lo" {
		t.Fatal("wrong socket binding", err, sockErr)
	}
}
