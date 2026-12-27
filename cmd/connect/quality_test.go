package main

import (
	"context"
	"example.org/lotsman/gate"
	"net"
	"testing"
)

func TestNoMixedProofsOrReplay(t *testing.T) {
	ctx := t.Context()
	first, second := 0, 0
	r := &routes{dial: []gate.Dial{
		func(context.Context) (net.Conn, error) { first++; return nil, gate.ErrKeep },
		func(context.Context) (net.Conn, error) { second++; a, b := net.Pipe(); b.Close(); return a, nil }},
		test: func(context.Context, gate.Dial) bool { return true }}
	if !r.verify(ctx) || !r.verify(ctx) {
		t.Fatal("primary proof")
	}
	if c, e := r.open(ctx); c != nil || e == nil || first != 1 || second != 0 {
		t.Fatal("replayed")
	}
	if r.finish(0, true) {
		t.Fatal("accepted stale success")
	}
	if !r.verify(ctx) {
		t.Fatal("backup proof")
	}
	if _, err := r.open(ctx); err == nil || second != 0 {
		t.Fatal("mixed proofs")
	}
	if !r.verify(ctx) {
		t.Fatal("second proof")
	}
	c, e := r.open(ctx)
	if e != nil || second != 1 {
		t.Fatal("backup unavailable")
	}
	c.Close()
}
