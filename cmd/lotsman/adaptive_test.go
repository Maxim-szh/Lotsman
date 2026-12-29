package main

import (
	"context"
	"encoding/json"
	"errors"
	"example.org/lotsman/gate"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestWorkingAddress(t *testing.T) {
	c := fixture(t)
	next := netip.MustParseAddr("8.8.8.8")
	ips := []netip.Addr{ip, next}
	c.direct = func(a netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) {
			if a == ip {
				return nil, syscall.ECONNRESET
			}
			l, r := net.Pipe()
			r.Close()
			return l, nil
		}
	}
	c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		conn, err := d(ctx)
		if err != nil {
			return false, gate.EarlyReset
		}
		conn.Close()
		return true, gate.Inconclusive
	}
	r, e := c.target("example.com", ips, ip)
	if e != nil {
		t.Fatal(e)
	}
	for range 2 {
		conn, e := r.Open(t.Context())
		if e != nil {
			t.Fatal(e)
		}
		conn.Close()
	}
	if !subsetWithPin(ips, ips[1:], next) || subsetWithPin(ips, ips[:1], next) || subsetWithPin(ips[:1], ips, ip) {
		t.Fatal("unsafe DNS reuse")
	}
}
func TestHistory(t *testing.T) {
	m := &history{}
	h := "example.com"
	for range 4 {
		m.sample(100 * time.Millisecond)
	}
	quick, _ := m.timing()
	for range 8 {
		m.sample(time.Second)
	}
	slow, _ := m.timing()
	before := m.gap(h, gate.EarlyReset)
	for range 2 {
		m.result(h, gate.EarlyReset, true, time.Second)
	}
	if slow <= quick || m.gap(h, gate.EarlyReset) >= before || m.gap(h, gate.ConnectTimeout) <= before {
		t.Fatal("adaptation")
	}
	file := filepath.Join(t.TempDir(), "history.json")
	if err := m.save(file); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), h) {
		t.Fatal("raw name stored")
	}
	var loaded history
	if err := loaded.load(file); err != nil || loaded.get(h).Score != 70 {
		t.Fatal(err)
	}
	loaded.prune(time.Now().Add(8 * 24 * time.Hour))
	if len(loaded.entries) != 0 {
		t.Fatal("stale")
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if loaded.load(file) == nil {
		t.Fatal("insecure file accepted")
	}
}
func TestControl(t *testing.T) {
	c := fixture(t)
	// Keep Darwin socket paths below the platform limit.
	dir, e := os.MkdirTemp("/tmp", "lm-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control")
	ln, e := c.admin(path)
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	call := func(req string) string {
		conn, e := net.Dial("unix", path)
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		conn.Write([]byte(req))
		var out json.RawMessage
		if e = json.NewDecoder(conn).Decode(&out); e != nil {
			t.Fatal(e)
		}
		return string(out)
	}
	if !strings.Contains(call(`{"method":"preview","mode":"direct","profile":"fast"}`), "fast") || c.current().Profile != "balanced" {
		t.Fatal("preview mutated")
	}
	if !strings.Contains(call(`{"method":"apply","mode":"direct","profile":"invalid"}`), "invalid") {
		t.Fatal("unsafe option")
	}
	call(`{"method":"apply","mode":"direct","profile":"fast"}`)
	if !strings.Contains(call(`{"method":"diagnose","host":"example.com"}`), `"policy":"direct"`) {
		t.Fatal("bad policy")
	}
	if strings.Contains(call(`{"method":"status"}`), "example.com") {
		t.Fatal("name leaked")
	}
}

type resetStream struct{ net.Conn }

func (resetStream) Read([]byte) (int, error) { return 16384, syscall.ECONNRESET }
func TestAfterHandshake(t *testing.T) {
	c := fixture(t)
	c.monitor = true
	for range 2 {
		conn, _ := c.observe("example.com", false, func(context.Context) (net.Conn, error) { return resetStream{}, nil })(t.Context())
		_, err := conn.Read(make([]byte, 16384))
		if !errors.Is(err, syscall.ECONNRESET) {
			t.Fatal(err)
		}
	}
	if c.stats.total.Repeated != 1 || c.stats.get("example.com").Score != 0 {
		t.Fatal("transfer signal")
	}
}

func TestTLSStall(t *testing.T) {
	hung := func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 4096)
			for {
				if _, e := b.Read(buf); e != nil {
					return
				}
			}
		}()
		return a, nil
	}
	if ok, f := handshake(t.Context(), "example.com", hung, 80*time.Millisecond); ok || f != gate.TLSStall {
		t.Fatal(f)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if ok, f := handshake(ctx, "example.com", hung, time.Second); ok || f != gate.Inconclusive {
		t.Fatal("outer deadline misclassified")
	}
}
func TestPolicyRestart(t *testing.T) {
	c := fixture(t)
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(dir, "profile.json")
	if e := c.loadPolicy(f); e != nil {
		t.Fatal(e)
	}
	c.api(request{Method: "apply", options: options{Profile: "careful", Mode: "direct"}})
	restored := fixture(t)
	if e := restored.loadPolicy(f); e != nil || restored.current().Mode != "direct" {
		t.Fatal(e)
	}
}

func TestConfirmedTLSStall(t *testing.T) {
	c := fixture(t)
	c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if h != "example.com" {
			return true, gate.Inconclusive
		}
		conn, err := d(ctx)
		if err != nil {
			return false, gate.TLSStall
		}
		conn.Close()
		return true, gate.Inconclusive
	}
	c.alternate = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	}
	r, err := c.target("example.com", []netip.Addr{ip}, ip)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := r.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if c.stats.total.Backup != 1 || c.stats.total.TLSStalls != 1 {
		t.Fatal("missing confirmation")
	}
	for _, other := range []string{"www.example.com", "cdn.example.com"} {
		sibling, e := c.target(other, []netip.Addr{ip}, ip)
		if e != nil || sibling.BackupActive() || sibling == r {
			t.Fatal("shared IP leaked policy")
		}
	}
	c.api(request{Method: "recheck", Host: "example.com"})
	r2, _ := c.target("example.com", []netip.Addr{ip}, ip)
	if r == r2 {
		t.Fatal("decision was retained")
	}
}

func TestFastBudget(t *testing.T) {
	c := fixture(t)
	c.settings.Store(&options{Profile: "fast", Mode: "auto"})
	if d, g := c.probeTiming(true); d != 1500*time.Millisecond || g != 250*time.Millisecond {
		t.Fatal(d, g)
	}
	if d, _ := c.probeTiming(false); d != 3500*time.Millisecond {
		t.Fatal("shortened confirmation")
	}
	for range 5 {
		c.stats.sample(600 * time.Millisecond)
	}
	if d, g := c.probeTiming(true); d != 3500*time.Millisecond || g != 0 {
		t.Fatal("shortened on slow link")
	}
}
func TestExitPolicy(t *testing.T) {
	c := fixture(t)
	c.extra = []string{"127.0.0.1:1081"}
	for _, idx := range []int{-1, 3, 2, 0} {
		res := c.api(request{Method: "apply", options: options{Mode: "auto", Profile: "balanced", Exit: idx}})
		saved, _ := res.(map[string]any)
		if (saved["saved"] == true) != (idx == 0 || idx == 2) {
			t.Fatal(idx)
		}
	}
}

func TestFastOutliers(t *testing.T) {
	c := fixture(t)
	c.settings.Store(&options{Profile: "fast", Mode: "auto"})
	for range 5 {
		c.stats.sample(80 * time.Millisecond)
	}
	c.stats.sample(2 * time.Second)
	if d, _ := c.probeTiming(true); d != 1350*time.Millisecond {
		t.Fatal(d)
	}
	c.stats.sample(time.Second)
	if d, _ := c.probeTiming(true); d != 3500*time.Millisecond {
		t.Fatal(d)
	}
}

func TestControlRetry(t *testing.T) {
	for _, tc := range []struct {
		f    gate.Failure
		want bool
	}{{gate.EarlyReset, true}, {gate.Inconclusive, false}} {
		c := fixture(t)
		attempts := 0
		c.check = func(context.Context, string, gate.Dial) (bool, gate.Failure) {
			attempts++
			return attempts == 2, tc.f
		}
		if c.control(c.controls[0])(t.Context()) != tc.want {
			t.Fatal(tc.f, attempts)
		}
	}
}

func TestQuickPoolRetryBeforeForwarding(t *testing.T) {
	c := fixture(t)
	c.extra = []string{"127.0.0.1:1085"}
	c.settings.Store(&options{Profile: "fast", Mode: "auto"})
	var probes, opened atomic.Int32
	c.alternate = func(netip.Addr) gate.Dial {
		return func(context.Context) (net.Conn, error) {
			opened.Add(1)
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}
	}
	c.check = func(ctx context.Context, h string, _ gate.Dial) (bool, gate.Failure) {
		if h != "example.com" {
			return true, gate.Inconclusive
		}
		if ctx.Value(budgetKey{}) != nil {
			return false, gate.EarlyReset
		}
		return probes.Add(1) > 2, gate.Inconclusive
	}
	r, err := c.target("example.com", []netip.Addr{ip}, ip)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := r.Open(context.WithValue(t.Context(), foregroundKey{}, true))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !r.BackupActive() || probes.Load() < 4 || opened.Load() != 1 {
		t.Fatal("missing confirmation or duplicate tunnel")
	}
}
