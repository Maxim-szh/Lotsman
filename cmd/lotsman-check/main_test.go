package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func sample(n int) job {
	j := job{host: "example.org", workers: 4, dial: 2, idle: 8}
	for i := range n {
		j.addrs = append(j.addrs, netip.AddrFrom4([4]byte{8, 8, 8, byte(i + 1)}))
	}
	return j
}

func TestGuard(t *testing.T) {
	for _, s := range []string{"example.internal 4 2 8 8.8.8.8", "name.local 4 2 8 8.8.8.8", "example.org 5 2 8 8.8.8.8", "example.org 4 2 8 8.8.8.8 8.8.8.8", "example.org 4 2 8 127.0.0.1", "example.org 4 2 8 198.18.1.1", "example.org 4 2 8 10.1.2.3", "example.org 4 2 8 ::1"} {
		if _, ok := parse(strings.Fields(s)); ok {
			t.Fatalf("accepted %q", s)
		}
	}
	if _, ok := parse(strings.Fields("example.org 4 2 8 8.8.8.8")); !ok {
		t.Fatal("valid rejected")
	}
}
func TestImmediateRefill(t *testing.T) {
	j := sample(8)
	var live, seen atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	last := make(chan struct{})
	r, err := j.run(ctx, func(ctx context.Context, a netip.Addr) (result, error) {
		if live.Add(1) > 4 {
			t.Error("too many workers")
		}
		defer live.Add(-1)
		seen.Add(1)
		switch a {
		case j.addrs[0]:
			select {
			case <-last:
			case <-ctx.Done():
				return result{}, ctx.Err()
			}
		case j.addrs[7]:
			close(last)
			return result{kind: "timeout"}, nil
		}
		return result{kind: "reset"}, nil
	})
	if err != nil || r.kind != "transport" || live.Load() != 0 || seen.Load() != 8 {
		t.Fatalf("pool %v %v", r.kind, err)
	}
}
func TestCancelOnVeto(t *testing.T) {
	j := sample(8)
	var started, done atomic.Int32
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ready := make(chan struct{})
	r, err := j.run(ctx, func(ctx context.Context, a netip.Addr) (result, error) {
		if started.Add(1) == 4 {
			close(ready)
		}
		defer done.Add(1)
		if a == j.addrs[1] {
			select {
			case <-ready:
			case <-ctx.Done():
			}
			return result{}, nil
		}
		<-ctx.Done()
		return result{}, ctx.Err()
	})
	if err != nil || r.kind != "" || started.Load() != 4 || done.Load() != 4 {
		t.Fatalf("veto %v %v", r.kind, err)
	}
}
func TestConsensus(t *testing.T) {
	j := sample(2)
	a := result{"partial", "/", 16384, bytes.Repeat([]byte{1}, 8192)}
	for _, tt := range []struct {
		other result
		want  string
	}{
		{a, "partial"}, {result{"partial", "/", 20481, a.prefix}, ""}, {result{"partial", "/foo", a.size, a.prefix}, ""},
		{result{"partial", "/", a.size, make([]byte, 8192)}, ""}, {result{kind: "timeout"}, ""}, {result{}, ""},
	} {
		r, e := j.run(t.Context(), func(_ context.Context, ip netip.Addr) (result, error) {
			if ip == j.addrs[0] {
				return a, nil
			}
			return tt.other, nil
		})
		if e != nil || r.kind != tt.want {
			t.Fatal("invalid consensus", r.kind, e)
		}
	}
}
func TestClassification(t *testing.T) {
	hdr := "HTTP/2 200\r\nContent-Type: text/html\r\n\r\n"
	body := strings.Repeat("x", 16384)
	for i, c := range []struct {
		meta       string
		rc         int
		h, b, want string
	}{
		{"000 0.000000 0.000000", 28, "", "", "timeout"},
		{"000 0.001 0.000000", 28, "", "", "tls-stall"},
		{"000 0.001 0.000000 Connection reset by peer", 35, "", "", "reset"},
		{"000 0.001 0.000000", 60, "", "", ""},
		{"000 0.001 0.001", 28, "", "", ""},
		{"200 0.01 0.02", 28, hdr, body, "partial"},
		{"200 0.01 0.02", 18, hdr, body, "truncated"},
		{"200 0.01 0.02 reset by peer", 56, hdr, body, "interrupted"},
		{"200 0.01 0.02", 28, hdr, body + "</HTML>", ""},
		{"200 0.01 0.02", 0, hdr, body, ""},
		{"200 0.01 0.02", 28, hdr, "short", ""},
		{"200 0.01 0.02", 28, strings.Replace(hdr, "Content-Type", "cf-mitigated: challenge\r\nContent-Type", 1), body, ""},
		{"403 0.01 0.02", 0, "HTTP/1.1 403 Forbidden\r\n\r\n", body, ""},
	} {
		r, _ := classify(c.meta, c.rc, []byte(c.h), []byte(c.b), "/", time.Second)
		if r.kind != c.want {
			t.Errorf("%d: got %s want %s", i, r.kind, c.want)
		}
	}
	for _, loc := range []string{"//host", "https://example.org.evil/", "/login", "/x?y", "/Account", "/../"} {
		if redirect("example.org", loc) != "" {
			t.Error(loc)
		}
	}
	if redirect("example.org", "https://example.org:443/about/") != "/about/" {
		t.Fatal("safe redirect")
	}
}
func TestSubprocess(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	j := sample(1)
	for _, tc := range []struct{ out, want string }{
		{"printf '000 0.000000 0.000000' >&2;exit 28", "timeout"},
		{"printf 'HTTP/2 200\\r\\nContent-Type: text/html\\r\\n\\r\\n' >\"$headers\"; head -c 16384 /dev/zero; printf '200 0.01 0.01' >&2;exit 28", "partial"},
		{"printf 'HTTP/1.1 200 OK\\r\\n\\r\\n' >\"$headers\"; printf '200 0.01 0.02' >&2", ""},
	} {
		script := filepath.Join(d, "client")
		src := fmt.Sprintf("#!/bin/sh\nwhile test $# -gt 0;do case \"$1\" in -D) headers=$2;;esac;shift;done\n%s\n", tc.out)
		if e := os.WriteFile(script, []byte(src), 0700); e != nil {
			t.Fatal(e)
		}
		r, e := j.probeWith(t.Context(), j.addrs[0], script)
		if e != nil || r.kind != tc.want {
			t.Fatal(r.kind, e)
		}
	}
	if _, err := j.probeWith(t.Context(), j.addrs[0], filepath.Join(d, "missing")); err == nil {
		t.Fatal("missing client")
	}
}
func TestBounded(t *testing.T) {
	w := limited{limit: 65536}
	_, e := io.Copy(&w, strings.NewReader(strings.Repeat("x", 70000)))
	if !errors.Is(e, io.ErrShortWrite) || !w.overflow || w.buf.Len() > 65536 {
		t.Fatal("overflow")
	}
}

func TestEvidenceFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	r := result{"partial", "/docs/", 16384, bytes.Repeat([]byte{1}, 8192)}
	if err := r.save(); err != nil {
		t.Fatal(err)
	}
	for f, v := range map[string]string{"prefix": string(r.prefix), "path": "/docs/\n", "length": "16384\n"} {
		b, err := os.ReadFile(f)
		if err != nil || string(b) != v {
			t.Fatal(f, err)
		}
	}
	if r.save() == nil {
		t.Fatal("overwrote prior proof")
	}
}
func TestFailureAndDeadline(t *testing.T) {
	j := sample(4)
	_, err := j.run(t.Context(), func(_ context.Context, _ netip.Addr) (result, error) { return result{}, io.ErrUnexpectedEOF })
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = j.run(ctx, func(_ context.Context, _ netip.Addr) (result, error) {
		t.Error("started on cancellation")
		return result{}, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
func TestAllTransport(t *testing.T) {
	for _, n := range []int{1, 4, 8} {
		for _, kind := range []string{"reset", "timeout", "tls-stall"} {
			j := sample(n)
			r, err := j.run(t.Context(), func(_ context.Context, _ netip.Addr) (result, error) { return result{kind: kind}, nil })
			want := kind
			if n > 1 && kind != "reset" {
				want = "transport"
			}
			if err != nil || r.kind != want {
				t.Fatal(n, r.kind, want, err)
			}
		}
	}
}
