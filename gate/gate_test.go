package gate

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

const h = "public.test"

func ok(context.Context) bool { return true }
func valid() Probes {
	return Probes{func(context.Context) Failure { return EarlyReset }, ok, [2]func(context.Context) bool{ok, ok}}
}
func TestNegative(t *testing.T) {
	for _, scenario := range []string{"slow", "control", "proxy", "revoked", "different", "policy", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			allowed := true
			g := New(h, func() bool { return allowed })
			p := valid()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch scenario {
			case "slow":
				p.Direct = func(context.Context) Failure { return Inconclusive }
			case "control":
				p.Controls[1] = func(context.Context) bool { return false }
			case "proxy":
				p.Alternate = func(context.Context) bool { return false }
			case "revoked":
				p.Alternate = func(context.Context) bool { g.Revoke(); return true }
			case "different":
				n := 0
				p.Direct = func(context.Context) Failure {
					n++
					if n == 2 {
						return MatchingCutoff
					}
					return EarlyReset
				}
			case "policy":
				allowed = false
			case "cancel":
				cancel()
			}
			if g.confirm(ctx, h, p, 0) || g.Active(h) {
				t.Fatal("false activation")
			}
		})
	}
}
func pair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	a, e := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	b, e := l.Accept()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}
func check(t *testing.T, a, b net.Conn) {
	t.Helper()
	a.SetWriteDeadline(time.Now().Add(time.Second))
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e := a.Write([]byte("one")); e != nil {
		t.Fatal(e)
	}
	var buf [3]byte
	if _, e := io.ReadFull(b, buf[:]); e != nil || string(buf[:]) != "one" {
		t.Fatal("stream damaged")
	}
}
func TestIsolatedSwitch(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	g := New(h, func() bool { return true })
	g.now = func() time.Time { return now }
	old, peer := pair(t)
	other, reader := pair(t)
	pending := Hold(h, old)
	inUse := Hold(h, other)
	if inUse.Take() != other {
		t.Fatal("handoff")
	}
	if !g.Confirm(ctx, h, valid()) || g.Active("cdn."+h) {
		t.Fatal("scope")
	}
	if wait := 3*time.Second - time.Since(pending.started); wait > 0 {
		time.Sleep(wait)
	}
	if _, err := g.Replace(ctx, pending, func(context.Context) (net.Conn, error) { return nil, ErrKeep }); err != ErrKeep {
		t.Fatal("unready")
	}
	if _, err := g.Replace(ctx, inUse, func(context.Context) (net.Conn, error) { t.Fatal("already bound"); return nil, nil }); err != ErrKeep {
		t.Fatal("in use")
	}
	next, target := pair(t)
	selected, err := g.Replace(ctx, pending, func(context.Context) (net.Conn, error) { return next, nil })
	if err != nil {
		t.Fatal(err)
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	var buf [1]byte
	if n, err := peer.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatal("old connection not closed cleanly")
	}
	check(t, selected, target)
	check(t, other, reader)
	now = now.Add(299 * time.Second)
	if !g.Active(h) {
		t.Fatal("early expiry")
	}
	now = now.Add(time.Second)
	if g.Active(h) {
		t.Fatal("stale lease")
	}
	check(t, selected, target)
	check(t, other, reader)
}

func TestTransportTieBreak(t *testing.T) {
	for _, tc := range []struct {
		name          string
		second, third Failure
		want          bool
		calls         int
	}{
		{"reset repeats", EarlyReset, EarlyReset, true, 3},
		{"stall repeats", EarlyReset, TLSStall, true, 3},
		{"unrelated", EarlyReset, ConnectTimeout, false, 3},
		{"recovered", EarlyReset, Inconclusive, false, 3},
		{"cutoff", MatchingCutoff, TLSStall, false, 2},
		{"unknown", Inconclusive, TLSStall, false, 2},
		{"same", TLSStall, Inconclusive, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := New(h, func() bool { return true })
			p := valid()
			calls := 0
			p.Direct = func(context.Context) Failure { calls++; return []Failure{TLSStall, tc.second, tc.third}[calls-1] }
			if g.confirm(t.Context(), h, p, 0) != tc.want || g.Active(h) != tc.want || calls != tc.calls {
				t.Fatalf("active=%v calls=%d", g.Active(h), calls)
			}
		})
	}
}

func TestObservedOverlap(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	g := New(h, func() bool { return true })
	p := valid()
	started := make(chan struct{}, 2)
	p.Direct = func(context.Context) Failure { started <- struct{}{}; return TLSStall }
	first := true
	p.Alternate = func(ctx context.Context) bool {
		if !first {
			return true
		}
		first = false
		select {
		case <-started:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if !g.ConfirmObserved(ctx, h, p, 250*time.Millisecond, TLSStall) || !g.Active(h) {
		t.Fatal("second direct observation waited for alternate")
	}
}
