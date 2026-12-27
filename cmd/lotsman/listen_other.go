//go:build !linux

package main

import "errors"

func (c *controller) transparent(cfg config) error { return errors.New("TPROXY requires Linux") }
