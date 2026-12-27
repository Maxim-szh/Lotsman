//go:build !linux

package netpath

import (
	"errors"
	"net"
)

func Bind(_ *net.Dialer, name string) error {
	if name != "" {
		return errors.New("interface selection requires Linux")
	}
	return nil
}
