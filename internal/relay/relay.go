// Package relay selects an upstream before acknowledging one HTTP CONNECT.
// It never parses, buffers for replay, or reissues an application request.
package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"example.org/lotsman/gate"
)

type Target struct {
	VerifiedDirect    func() bool
	Suspect           func(context.Context)
	RestoreUntil      time.Time
	Schedule          func(*Relay, func(context.Context, time.Time) bool)
	Failed            func(*Relay)
	Name              string
	Allowed           func() bool
	Direct, Alternate gate.Dial
	Probes            gate.Probes
	Gap               func(gate.Failure) time.Duration
	Result            func(gate.Failure, bool, time.Duration)
}
type Relay struct {
	target      Target
	gate        *gate.Gate
	slots       chan struct{}
	mu          sync.Mutex
	probing     chan struct{}
	directUntil time.Time
	retryAfter  time.Time
	failures    int
}

func New(t Target) (*Relay, error) {
	if t.Name == "" || t.Allowed == nil || t.Direct == nil || t.Alternate == nil || t.Probes.Direct == nil || t.Probes.Alternate == nil || t.Probes.Controls[0] == nil || t.Probes.Controls[1] == nil {
		return nil, errors.New("incomplete relay configuration")
	}
	g := gate.New(t.Name, t.Allowed)
	if !t.RestoreUntil.IsZero() {
		g.Restore(t.Name, t.RestoreUntil)
	}
	return &Relay{target: t, gate: g, slots: make(chan struct{}, 8)}, nil
}

// Only count failures while opening a previously confirmed upstream.
// Never replay a client write or silently choose direct during cooldown.
func (r *Relay) outcome(ok bool, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Before(r.retryAfter) {
		return
	}
	if ok {
		r.failures = 0
		r.retryAfter = time.Time{}
		return
	}
	if r.failures < 5 {
		r.failures++
	}
	r.directUntil = time.Time{}
	r.retryAfter = now.Add(time.Second << r.failures)
	r.gate.Revoke()
}

// Collapse concurrent browser connections into a single decision.
// The first direct observation starts the comparison. The gate requires two
// complete, matching rounds from independent connections.
func (r *Relay) Prepare(ctx context.Context) error { return r.decide(ctx) }
func (r *Relay) decide(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !r.target.Allowed() {
			return gate.ErrKeep
		}
		if r.gate.Active(r.target.Name) {
			return nil
		}
		r.mu.Lock()
		if time.Now().Before(r.retryAfter) {
			r.mu.Unlock()
			return gate.ErrKeep
		}
		if time.Now().Before(r.directUntil) {
			r.mu.Unlock()
			return nil
		}
		if wait := r.probing; wait != nil {
			r.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-wait:
				continue
			}
		}
		if r.gate.Active(r.target.Name) {
			r.mu.Unlock()
			return nil
		}
		wait := make(chan struct{})
		r.probing = wait
		r.mu.Unlock()
		start := time.Now()
		hint := r.target.Probes.Direct(ctx)
		if hint == gate.EarlyReset || hint == gate.MatchingCutoff || hint == gate.ConnectTimeout || hint == gate.TLSStall || hint == gate.MixedTransport {
			gap := 2 * time.Second
			if r.target.Gap != nil {
				gap = r.target.Gap(hint)
			}
			if r.target.Suspect != nil && ctx.Err() == nil {
				r.target.Suspect(ctx)
			}
			if r.gate.ConfirmObserved(ctx, r.target.Name, r.target.Probes, gap, hint) && r.target.Schedule != nil {
				r.target.Schedule(r, r.gate.Promotion(r.target.Name, r.target.Probes))
			}
		}
		if r.target.Result != nil {
			r.target.Result(hint, r.gate.Active(r.target.Name), time.Since(start))
		}
		r.mu.Lock()
		if ctx.Err() == nil && !r.gate.Active(r.target.Name) {
			ttl := 5 * time.Second
			if r.target.VerifiedDirect != nil && r.target.VerifiedDirect() {
				ttl = 30 * time.Second
			}
			r.directUntil = time.Now().Add(ttl)
		}
		r.probing = nil
		close(wait)
		r.mu.Unlock()
		return ctx.Err()
	}
}

// Revoke invalidates pending promotions without closing existing streams.
func (r *Relay) Revoke() { r.gate.Revoke() }

// BackupActive does not extend an existing decision.
func (r *Relay) BackupActive() bool { return r.gate.Active(r.target.Name) }

// Open chooses a path before any client bytes are forwarded.
func (r *Relay) Open(ctx context.Context) (net.Conn, error) {
	if err := r.decide(ctx); err != nil {
		return nil, err
	}
	if !r.target.Allowed() {
		return nil, gate.ErrKeep
	}
	alt := r.gate.Active(r.target.Name)
	if !alt {
		r.mu.Lock()
		directOK := time.Now().Before(r.directUntil) && !time.Now().Before(r.retryAfter)
		r.mu.Unlock()
		if !directOK {
			return nil, gate.ErrKeep
		}
	}
	dial := r.target.Direct
	if alt {
		dial = r.target.Alternate
	}
	c, err := dial(ctx)
	if err != nil || c == nil || ctx.Err() != nil || !r.target.Allowed() || (alt && !r.gate.Active(r.target.Name)) {
		if c != nil {
			c.Close()
		}
		if !alt && ctx.Err() == nil {
			r.ForgetDirect()
		}
		if alt && ctx.Err() == nil && (err != nil || c == nil) && r.target.Allowed() {
			r.outcome(false, time.Now())
			if r.target.Failed != nil {
				r.target.Failed(r)
			}
		}
		return nil, gate.ErrKeep
	}
	if alt {
		r.outcome(true, time.Now())
	}
	return c, nil
}

// Limit unused tunnels without interrupting an active transfer in either direction.
type activity struct {
	src  io.Reader
	a, b net.Conn
}

func (s activity) Read(p []byte) (int, error) {
	n, err := s.src.Read(p)
	if n > 0 {
		deadline := time.Now().Add(2 * time.Minute)
		s.a.SetDeadline(deadline)
		s.b.SetDeadline(deadline)
	}
	return n, err
}

func (r *Relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.ServeWithDial(w, q, r.Open)
}

// ServeWithDial retains CONNECT validation and admission limits during a DNS refresh.
func (r *Relay) ServeWithDial(w http.ResponseWriter, q *http.Request, open gate.Dial) {
	w.Header().Set("Connection", "close")
	authority := net.JoinHostPort(r.target.Name, "443")
	if q.Method != http.MethodConnect || q.ProtoMajor != 1 || q.RequestURI != authority || q.Host != authority || q.ContentLength != 0 || len(q.TransferEncoding) != 0 || !r.target.Allowed() {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	ServeTunnel(w, q, open)
}

// ServeTunnel receives an already validated CONNECT request.
func ServeTunnel(w http.ResponseWriter, q *http.Request, open gate.Dial) {
	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unsupported", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(q.Context(), 18*time.Second)
	defer cancel()
	upstream, err := open(ctx)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, rw, err := h.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	deadline := time.Now().Add(2 * time.Minute)
	if client.SetDeadline(deadline) != nil || upstream.SetDeadline(deadline) != nil {
		return
	}
	if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}
	// Keep bytes already read by net/http (pipelined TLS hello).
	Bridge(client, upstream, rw.Reader)
}

// Bridge copies an opaque stream, including any bytes read ahead by the caller.
func Bridge(client, upstream net.Conn, reader io.Reader) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := copyStream(upstream, activity{reader, client, upstream})
		if t, ok := upstream.(interface{ CloseWrite() error }); ok && err == nil {
			t.CloseWrite()
		} else {
			upstream.Close()
		}
	}()
	copyStream(client, activity{upstream, client, upstream})
	client.Close()
	upstream.Close()
	<-done
}

// ForgetDirect expires only the positive path hint. An active alternate is unaffected.
func (r *Relay) ForgetDirect() {
	r.mu.Lock()
	r.directUntil = time.Time{}
	r.mu.Unlock()
}

// Hide TCPConn.ReadFrom so it cannot allocate another 32 KiB fallback buffer.
// A small bounded free list avoids retaining peak concurrency after a burst.
var idleBuffers = make(chan *[16384]byte, 8)

func copyStream(dst io.Writer, src activity) (int64, error) {
	var buf *[16384]byte
	select {
	case buf = <-idleBuffers:
	default:
		buf = new([16384]byte)
	}
	n, err := io.CopyBuffer(struct{ io.Writer }{dst}, src, buf[:])
	clear(buf[:])
	select {
	case idleBuffers <- buf:
	default:
	}
	return n, err
}
