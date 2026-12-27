package gate

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The HTTP transport receives a single upstream before writing its TLS hello.
// A non-idempotent synthetic POST must arrive once, with no replay on expiry.
func TestOneHTTPSRequest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		data, err := io.ReadAll(io.LimitReader(r.Body, 32))
		if err != nil || r.Method != "POST" || string(data) != "fixture" || r.TLS == nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	client := server.Client()
	tr := client.Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	defer tr.CloseIdleConnections()
	host := server.Listener.Addr().String()
	name, _, err := net.SplitHostPort(host)
	if err != nil || !net.ParseIP(name).IsLoopback() {
		t.Fatal("requires loopback")
	}
	// Synthetic gate used only in this test, without production eligibility.
	g := New(name, func() bool { return true })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if !g.confirm(ctx, name, valid(), 0) {
		t.Fatal("fixture setup")
	}
	unused, peer := pair(t)
	pending := Hold(name, unused)
	pending.started = pending.started.Add(-4 * time.Second)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != host {
			return nil, ErrKeep
		}
		return g.Replace(ctx, pending, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		})
	}
	client.Transport = tr
	req, err := http.NewRequestWithContext(ctx, "POST", server.URL, strings.NewReader("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	g.Revoke()
	if res.StatusCode != 204 || requests.Load() != 1 {
		t.Fatal("incorrect delivery count")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := peer.Read(b[:]); n != 0 || err != io.EOF {
		t.Fatal("data sent before selection")
	}
}
