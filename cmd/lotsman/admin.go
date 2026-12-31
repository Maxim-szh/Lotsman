package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"example.org/lotsman/internal/netpath"
)

type options struct {
	Exit    int    `json:"exit"`
	Profile string `json:"profile"`
	Mode    string `json:"mode"`
}
type request struct {
	options
	Host   string `json:"host"`
	Method string `json:"method"`
}

func (o options) valid() bool {
	return (o.Mode == "auto" || o.Mode == "direct") && (o.Profile == "fast" || o.Profile == "balanced" || o.Profile == "careful")
}
func (c *controller) current() options {
	if o := c.settings.Load(); o != nil {
		return *o
	}
	return options{Mode: "auto", Profile: "balanced"}
}
func (o options) scale(d time.Duration) time.Duration {
	switch o.Profile {
	case "fast":
		return d * 3 / 4
	case "careful":
		return d * 3 / 2
	}
	return d
}
func (c *controller) timeout() time.Duration {
	t, _ := c.stats.timing()
	return min(3200*time.Millisecond, max(1200*time.Millisecond, c.current().scale(t)))
}
func (c *controller) api(q request) any {
	bad := map[string]bool{"invalid": true}
	switch q.Method {
	case "reserve", "services", "unreserve":
		return c.services(q)
	case "status":
		t := c.timeout()
		active := 0
		if lease := c.aliasReady.Load(); lease != nil && time.Now().Before(lease.until) {
			active = len(lease.records)
		}
		c.stats.Lock()
		defer c.stats.Unlock()
		return map[string]any{"settings": c.current(), "exit_count": len(c.extra) + 1, "dns_shared": c.sharedDNS.Load(),
			"dns_us": c.dnsUS.Load(), "tcp_us": c.tcpUS.Load(), "tls_us": c.tlsUS.Load(),
			"aliases_active": active, "aliases_allocated": c.aliasAllocated.Load(), "aliases_rebound": c.aliasRebound.Load(), "aliases_full": c.aliasFull.Load(), "aliases_withdrawn": c.aliasWithdrawn.Load(),
			"udp_refused": c.udpRefused.Load(), "udp_malformed": c.udpMalformed.Load(), "udp_post_reply": c.udpPostReply.Load(),
			"udp_control_eof": c.udpControlEOF.Load(), "udp_idle_eof": c.udpIdleEOF.Load(),
			"udp_bind_errors": c.udpBindErr.Load(), "udp_open_errors": c.udpOpenErr.Load(), "udp_receive_errors": c.udpReceiveErr.Load(), "udp_client_errors": c.udpClientErr.Load(), "udp_refresh_errors": c.udpRefreshErr.Load(), "udp_send_errors": c.udpSendErr.Load(),
			"quic_hints": c.quicHints.Load(), "quic_hint_errors": c.quicHintErrors.Load(), "udp_unanswered": c.udpUnanswered.Load(), "udp_sessions": c.udpSessions.Load(), "udp_tx": c.udpSent.Load(), "udp_rx": c.udpReceived.Load(), "udp_drops": c.udpDrops.Load(), "udp_errors": c.udpErrors.Load(), "assets": c.discovered.Load(), "related": c.checkedRelated.Load(), "counts": c.stats.total, "entries": len(c.stats.entries), "timeout_ms": t.Milliseconds(), "latency_ms": c.stats.latency.Milliseconds(), "persistent": c.persistHistory, "save_error": c.stats.persistError, "transport": c.transport, "version": version}
	case "preview", "apply":
		if !q.options.valid() || q.Exit < 0 || q.Exit > len(c.extra)+1 {
			return bad
		}
		if q.Method == "apply" {
			c.applyMu.Lock()
			defer c.applyMu.Unlock()
			if c.policyFile != "" && writePolicy(c.policyFile, q.options) != nil {
				return map[string]bool{"write_error": true}
			}
			c.mu.Lock()
			c.settings.Store(&q.options)
			for _, r := range c.cache {
				r.Revoke()
			}
			c.cache = nil
			c.queue = nil
			c.mu.Unlock()
		}
		base, _ := c.stats.timing()
		return map[string]any{"settings": q.options, "timeout_ms": min(3200, max(1200, q.options.scale(base).Milliseconds())), "saved": q.Method == "apply", "persistent": c.policyFile != ""}
	case "diagnose", "recheck":
		h := strings.ToLower(strings.TrimSpace(q.Host))
		if !netpath.PublicName(h) {
			return bad
		}
		policy := "auto"
		if c.excluded(h) {
			policy = "direct"
		}
		if q.Method == "recheck" {
			c.invalidate(h)
		}
		return map[string]any{"policy": policy, "last": c.stats.get(h), "cleared": q.Method == "recheck"}
	}
	return bad
}

// The control socket is optional and private. No TCP management listener.
func privateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return os.ErrPermission
	}
	return nil
}
func (c *controller) admin(path string) (net.Listener, error) {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, os.ErrExist
		}
		conn, e := net.DialTimeout("unix", path, time.Second)
		if e == nil {
			conn.Close()
			return nil, os.ErrExist
		}
		if !errors.Is(e, syscall.ECONNREFUSED) {
			return nil, e
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			var q request
			dec := json.NewDecoder(io.LimitReader(conn, 1024))
			dec.DisallowUnknownFields()
			if dec.Decode(&q) == nil {
				json.NewEncoder(conn).Encode(c.api(q))
			}
			conn.Close()
		}
	}()
	return ln, nil
}
func command(path, method string) error {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	metrics := method == "metrics"
	if metrics {
		method = "status"
	}
	var q request
	if method != "status" && method != "services" {
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 1024)).Decode(&q); err != nil {
			return err
		}
	}
	q.Method = method
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if err = json.NewEncoder(conn).Encode(q); err != nil {
		return err
	}
	var data json.RawMessage
	if err = json.NewDecoder(io.LimitReader(conn, 256<<10)).Decode(&data); err != nil {
		return err
	}
	if metrics {
		return writeMetrics(os.Stdout, data)
	}
	_, err = fmt.Println(string(data))
	return err
}
func (c *controller) maintenance(ctx context.Context, path string) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.jobs = make(chan related, 8)
	c.checks = make(chan verification, 32)
	c.flush = make(chan struct{}, 1)
	wait := c.background(ctx)
	go func() {
		defer close(done)
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-c.flush:
				c.stats.save(path)
			case <-ticker.C:
				c.stats.save(path)
			case <-ctx.Done():
				wait()
				c.stats.save(path)
				return
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (c *controller) loadPolicy(path string) error {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	c.policyFile = path
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024 || info.Mode().Perm()&0077 != 0 {
		return os.ErrPermission
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var o options
	if json.Unmarshal(b, &o) != nil || !o.valid() || o.Exit < 0 || o.Exit > len(c.extra)+1 {
		return os.ErrInvalid
	}
	c.settings.Store(&o)
	return nil
}
func writePolicy(path string, o any) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(o)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (c *controller) invalidate(h string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidateLocked(h)
}
func (c *controller) invalidateLocked(h string) {
	keep := c.queue[:0]
	for _, k := range c.queue {
		if strings.HasPrefix(k, h+"|") {
			if r := c.cache[k]; r != nil {
				r.Revoke()
			}
			delete(c.cache, k)
		} else {
			keep = append(keep, k)
		}
	}
	c.queue = keep
	c.forgetLocked(h)
}
