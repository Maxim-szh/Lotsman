package gate

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

// Use real loopback sockets. No connection is made to an external site.
func TestLocalRounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	g := New(h, func() bool { return true })
	resets := 0
	directPairs, healthyPairs := make(chan [2]net.Conn, 2), make(chan [2]net.Conn, 2)
	for range 2 {
		for _, ch := range []chan [2]net.Conn{directPairs, healthyPairs} {
			a, b := pair(t)
			ch <- [2]net.Conn{a, b}
		}
	}
	p := valid()
	p.Direct = func(ctx context.Context) Failure {
		peers := <-directPairs
		a, b := peers[0], peers[1]
		defer a.Close()
		if b.(*net.TCPConn).SetLinger(0) != nil || b.Close() != nil {
			return Inconclusive
		}
		a.SetReadDeadline(time.Now().Add(time.Second))
		var buf [1]byte
		if _, err := a.Read(buf[:]); errors.Is(err, syscall.ECONNRESET) {
			resets++
			return EarlyReset
		}
		return Inconclusive
	}
	p.Alternate = func(ctx context.Context) bool {
		peers := <-healthyPairs
		a, b := peers[0], peers[1]
		defer a.Close()
		defer b.Close()
		a.SetDeadline(time.Now().Add(time.Second))
		b.SetDeadline(time.Now().Add(time.Second))
		if _, err := b.Write([]byte("X")); err != nil {
			return false
		}
		var buf [1]byte
		n, err := a.Read(buf[:])
		return n == 1 && err == nil && buf[0] == 'X'
	}
	if !g.Confirm(ctx, h, p) || resets != 2 {
		t.Fatal("missing two independent resets")
	}
	// Simulate the original stream being handed to the client during tunnel setup.
	a, b := pair(t)
	candidate := Hold(h, a)
	candidate.started = time.Now().Add(-4 * time.Second)
	alternate, peer := pair(t)
	_, err := g.Replace(ctx, candidate, func(context.Context) (net.Conn, error) {
		if candidate.Take() != a {
			t.Fatal("lost direct handle")
		}
		return alternate, nil
	})
	if !errors.Is(err, ErrKeep) {
		t.Fatal("unexpected cutover")
	}
	check(t, a, b)
	var buf [1]byte
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := peer.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("unused tunnel received bytes")
	}
}

func TestCutoverCancelled(t *testing.T) {
	for _, reason := range []string{"revoked", "expired", "excluded", "cancelled", "fresh"} {
		t.Run(reason, func(t *testing.T) {
			now := time.Now()
			allowed := true
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			g := New(h, func() bool { return allowed })
			g.now = func() time.Time { return now }
			if !g.confirm(ctx, h, valid(), 0) {
				t.Fatal("setup failed")
			}
			a, b := pair(t)
			standby, peer := pair(t)
			p := Hold(h, a)
			if reason != "fresh" {
				p.started = p.started.Add(-4 * time.Second)
			}
			selected, err := g.Replace(ctx, p, func(context.Context) (net.Conn, error) {
				switch reason {
				case "revoked":
					g.Revoke()
				case "expired":
					now = now.Add(Lifetime)
				case "excluded":
					allowed = false
				case "cancelled":
					cancel()
				default:
					t.Fatal("fresh connection must not be switched")
				}
				return standby, nil
			})
			if selected != nil || !errors.Is(err, ErrKeep) || p.Take() != a {
				t.Fatal("lost direct connection")
			}
			check(t, a, b)
			if reason != "fresh" {
				peer.SetReadDeadline(time.Now().Add(time.Second))
				var buf [1]byte
				if n, err := peer.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatal("standby still open")
				}
			}
		})
	}
}
