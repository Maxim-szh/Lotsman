package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"example.org/lotsman/gate"
)

// Evidence for a public GET lives only in this comparison. Never retain
// response contents, redirect locations or data from a client connection.
type fragment struct {
	prefix           [32]byte
	length, received int64
}

func sampleBody(r *http.Response, full bool) (fragment, bool) {
	// For chunked HTTP/1.1 the final chunk and a complete document
	// must both be present on the alternate path. Never trust a bare EOF.
	chunked := r.ContentLength == -1 && len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked"
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "text/html" || r.StatusCode != 200 || r.Header.Get("Cf-Mitigated") != "" ||
		r.Header.Get("Content-Encoding") != "" || (!chunked && r.ContentLength < 20000) || r.ContentLength > 2<<20 {
		return fragment{}, false
	}
	limit := int64(65537)
	if full {
		limit = r.ContentLength + 1
		if chunked {
			limit = (2 << 20) + 1
		}
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	n := int64(len(b))
	if n < 12000 {
		return fragment{}, false
	}
	if full {
		if err != nil || n < 20000 || n > 2<<20 || (!chunked && n != r.ContentLength) || !bytes.Contains(bytes.ToLower(b[n-4096:]), []byte("</html>")) {
			return fragment{}, false
		}
	} else {
		if n > 65536 || (!chunked && n+8192 > r.ContentLength) || bytes.Contains(bytes.ToLower(b), []byte("</html>")) {
			return fragment{}, false
		}
		var ne net.Error
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET) && !(errors.As(err, &ne) && ne.Timeout()) {
			return fragment{}, false
		}
	}
	return fragment{sha256.Sum256(b[:8192]), r.ContentLength, n}, true
}
func completeMatch(part, full fragment) bool {
	if part.prefix != full.prefix || full.received < part.received+8192 {
		return false
	}
	return part.length == -1 || part.length == full.received
}

// Apply the shorter idle budget only to anonymous direct probes after a
// substantial decoded body. TLS, slow starts and full backup reads keep
// their original deadlines. Progress renews the idle budget.
type progressBody struct {
	io.ReadCloser
	conn net.Conn
	read int
	idle time.Duration
}

func (p *progressBody) Read(b []byte) (int, error) {
	if p.read >= 12000 {
		if err := p.conn.SetReadDeadline(time.Now().Add(p.idle)); err != nil {
			return 0, net.ErrClosed
		}
	}
	n, err := p.ReadCloser.Read(b)
	p.read += n
	return n, err
}

func (c *controller) rootSample(ctx context.Context, h string, dial gate.Dial, full bool) (fragment, bool) {
	ctx, cancel := context.WithTimeout(ctx, 2400*time.Millisecond)
	defer cancel()
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != h+":443" {
				return nil, net.ErrClosed
			}
			return dial(ctx)
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+h+"/", nil)
	if err != nil {
		return fragment{}, false
	}
	var conn net.Conn
	if !full && c.releaseStalled && c.current().Profile == "fast" {
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { conn = info.Conn }}))
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return fragment{}, false
	}
	defer resp.Body.Close()
	if conn != nil {
		idle := max(550*time.Millisecond, 2*c.stats.fastBase())
		if idle < 1500*time.Millisecond {
			resp.Body = &progressBody{ReadCloser: resp.Body, conn: conn, idle: idle}
		}
	}
	return sampleBody(resp, full)
}

func (c *controller) confirmIdle(ctx context.Context, h string, pin netip.Addr, old evidence) bool {
	if c.excluded(h) || c.protectedIP(pin) || !c.cut {
		return false
	}
	select {
	case c.cutSlot <- struct{}{}:
		defer func() { <-c.cutSlot }()
	default:
		return false
	}
	f, ok := c.rootSample(ctx, h, c.direct(pin), false)
	// Encrypted browser bytes may differ from an identity-encoded GET.
	// A mismatch requires two independently matching truncated public GETs.
	consistent := ok && wireMatch(old.LastKB, f)
	if ok && !consistent && ctx.Err() == nil {
		second, valid := c.rootSample(ctx, h, c.direct(pin), false)
		consistent = valid && sameCut(f, second)
	}
	matched := false
	c.stats.update(h, func(e *evidence, n *counts) {
		if e.Cuts != 1 || e.LastBackup || e.CutTime != old.CutTime || !recentCut(e.CutTime) {
			return
		}
		// TLS framing and response headers contribute to the observed wire size.

		if !consistent || ctx.Err() != nil || e.LastKB != old.LastKB {
			n.BodyUnconfirmed++
			return
		}
		e.Cuts++
		n.Repeated++
		matched = true
	})
	return matched
}

func (c *controller) verifyCut(ctx context.Context, h string, ips []netip.Addr, alt gate.Dial) bool {
	if !c.cut || c.excluded(h) || len(ips) == 0 || len(ips) > 4 {
		return false
	}
	e := c.stats.get(h)
	if e.LastBackup || e.Cuts < 2 || !recentCut(e.CutTime) {
		return false
	}
	select {
	case c.cutSlot <- struct{}{}:
		defer func() { <-c.cutSlot }()
	default:
		return false
	}
	if !slices.Equal(c.resolve(ctx, h), ips) {
		return false
	}
	type vote struct {
		f  fragment
		ok bool
	}
	// A live interruption and an independent reproduction are required above.
	// Overlap the anonymous backup GET with the address sweep, never the client.
	var backup chan vote
	if c.releaseStalled && c.current().Profile == "fast" {
		child, cancel := context.WithCancel(ctx)
		defer cancel()
		backup = make(chan vote, 1)
		go func() { f, ok := c.rootSample(child, h, alt, true); backup <- vote{f, ok} }()
	}
	ch := make(chan vote, len(ips))
	for _, ip := range ips {
		go func() { f, ok := c.rootSample(ctx, h, c.direct(ip), false); ch <- vote{f, ok} }()
	}
	var first fragment
	valid := true
	var largest int64
	for i := range ips {
		v := <-ch
		if i == 0 {
			first = v.f
		}
		largest = max(largest, v.f.received)
		if !v.ok || !sameCut(first, v.f) {
			valid = false
		}
	}
	if !valid || ctx.Err() != nil || c.excluded(h) {
		c.stats.Lock()
		c.stats.total.BodyUnconfirmed++
		c.stats.Unlock()
		return false
	}
	first.received = largest
	var complete fragment
	var ok bool
	if backup != nil {
		v := <-backup
		complete, ok = v.f, v.ok
	} else {
		complete, ok = c.rootSample(ctx, h, alt, true)
	}
	verified := ctx.Err() == nil && ok && completeMatch(first, complete)
	c.stats.Lock()
	if verified {
		c.stats.total.BodyVerified++
	} else {
		c.stats.total.BodyUnconfirmed++
	}
	c.stats.Unlock()
	return verified
}
func recentCut(t int64) bool { age := time.Now().Unix() - t; return age >= 0 && age <= 120 }

func wireMatch(kb int64, f fragment) bool {
	delta := kb*1024 - f.received
	return delta >= -1024 && delta <= 8192
}
func sameCut(a, b fragment) bool {
	tolerance := int64(1024)
	if a.length == -1 {
		tolerance = 4096
	}
	return a.prefix == b.prefix && a.length == b.length && a.received-b.received <= tolerance && b.received-a.received <= tolerance
}
