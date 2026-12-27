//go:build !linux

package main

import (
	"errors"
	"net"
)

func bindInterface(_ *net.Dialer, name string) error {
	if name != "" {
		return errors.New("interface selection requires Linux")
	}
	return nil
}
