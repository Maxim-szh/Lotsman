package main

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// Bind each new TCP socket before connect. Never fall back to the default
// table when the requested device has disappeared or binding fails.
func bindInterface(d *net.Dialer, name string) error {
	if name == "" {
		return nil
	}
	link, err := net.InterfaceByName(name)
	if err != nil || link.Flags&net.FlagUp == 0 {
		return fmt.Errorf("network interface unavailable")
	}
	d.Control = func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return err
		}
		return sockErr
	}
	return nil
}
