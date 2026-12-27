//go:build !linux

package main

import (
	"context"
	"errors"
)

func (c *controller) transparent(ctx context.Context, cfg config) error {
	return errors.New("TPROXY requires Linux")
}
