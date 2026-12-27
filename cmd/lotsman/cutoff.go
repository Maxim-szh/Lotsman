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
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "text/html" || r.StatusCode != 200 || r.Header.Get("Cf-Mitigated") != "" ||
		r.Header.Get("Content-Encoding") != "" || r.ContentLength < 20000 || r.ContentLength > 2<<20 {
		return fragment{}, false
	}
	limit := int64(65537)
	if full {
		limit = r.ContentLength + 1
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit))
	n := int64(len(b))
	if n < 12000 {
		return fragment{}, false
	}
	if full {
		if err != nil || n != r.ContentLength || !bytes.Contains(bytes.ToLower(b[n-4096:]), []byte("</html>")) {
			return fragment{}, false
		}
	} else {
		if n > 65536 || n+8192 > r.ContentLength || bytes.Contains(bytes.ToLower(b), []byte("</html>")) {
			return fragment{}, false
		}
		var ne net.Error
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, syscall.ECONNRESET) && !(errors.As(err, &ne) && ne.Timeout()) {
			return fragment{}, false
		}
	}
	return fragment{sha256.Sum256(b[:8192]), r.ContentLength, n}, true
}
func rootSample(ctx context.Context, h string, dial gate.Dial, full bool) (fragment, bool) {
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
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return fragment{}, false
	}
	defer resp.Body.Close()
	return sampleBody(resp, full)
}

func (c *controller) verifyCut(ctx context.Context, h string, ips []netip.Addr, pin netip.Addr) bool {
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
	ch := make(chan vote, len(ips))
	for _, ip := range ips {
		go func() { f, ok := rootSample(ctx, h, c.direct(ip), false); ch <- vote{f, ok} }()
	}
	var first fragment
	valid := true
	for i := range ips {
		v := <-ch
		if i == 0 {
			first = v.f
		}
		if !v.ok || v.f.prefix != first.prefix || v.f.length != first.length || v.f.received-first.received > 1024 || first.received-v.f.received > 1024 {
			valid = false
		}
	}
	if !valid || ctx.Err() != nil || c.excluded(h) {
		return false
	}
	complete, ok := rootSample(ctx, h, c.alternate(pin), true)
	return ctx.Err() == nil && ok && complete.length == first.length && complete.prefix == first.prefix
}
func recentCut(t int64) bool { age := time.Now().Unix() - t; return age >= 0 && age <= 120 }
