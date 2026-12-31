package main

import (
	"context"
	"example.org/lotsman/internal/netpath"
	"net"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestRelayGuard(t *testing.T) {
	cfg := baseConfig()
	cfg.relayUDP = true
	if _, e := cfg.build(); e == nil {
		t.Fatal("requires transparent client")
	}
	cfg.client = "10.0.0.2"
	cfg.listen = "0.0.0.0:18082"
	cfg.guarded = true
	if _, e := cfg.build(); e == nil {
		t.Fatal("missing dedicated target")
	}
	cfg.quic = "example.com=" + ip.String()
	if _, e := cfg.build(); e != nil {
		t.Fatal(e)
	}
	cfg.extra = "127.0.0.1:1085"
	if _, e := cfg.build(); e != nil {
		t.Fatal(e)
	}
}

func relayFixture(t *testing.T) (*controller, netip.Addr) {
	t.Helper()
	client := netip.MustParseAddr("10.0.0.2")
	c := fixture(t)
	h := "example.com"
	if err := c.configureQUIC(config{guarded: true, client: client.String(), quic: h + "=" + ip.String()}); err != nil {
		t.Fatal(err)
	}
	k := h + "|" + ip.String() + "|" + ip.String()
	c.stats.update(h, func(e *evidence, _ *counts) {
		e.Confirmed = keyOf(c.routeScope + "|" + k)
		e.Expires = time.Now().Add(time.Hour).Unix()
	})
	if _, e := c.target(h, []netip.Addr{ip}, ip); e != nil {
		t.Fatal(e)
	}
	c.noteDNS(h, []netip.Addr{ip})
	if len(c.quicSet()) != 1 {
		t.Fatal("fixture not active")
	}
	return c, client
}

type loopLink struct {
	data   chan []byte
	closed chan struct{}
}

func (l *loopLink) Send(b []byte) error { l.data <- b; return nil }
func (l *loopLink) Receive(b []byte) ([]byte, error) {
	select {
	case msg := <-l.data:
		return b[:copy(b, msg)], nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *loopLink) Close() { close(l.closed) }

// Invoked only inside the verified network namespace.
func testRelay(t *testing.T) {
	testRelayAt(t, ip)
	testRelayAt(t, netip.MustParseAddr("198.19.255.1"))
}
func testRelayAt(t *testing.T, destination netip.Addr) {
	c, client := relayFixture(t)
	if destination != ip {
		if err := c.configureQUIC(aliasConfig("example.com=" + destination.String() + "@" + ip.String())); err != nil {
			t.Fatal(err)
		}
		c.noteDNS("example.com", []netip.Addr{ip})
		c.noteDNS("other.example.org", []netip.Addr{ip})
	}
	other := netip.MustParseAddr("10.0.0.3")
	unselected := netip.MustParseAddr("10.0.0.4")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ln, e := transparentUDP(ctx, "0.0.0.0:18082", true)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		done <- c.serveUDP(ctx, ln, []netip.Addr{client, other}, func(context.Context, netip.Addr) (packetLink, error) {
			return &loopLink{make(chan []byte, 2), make(chan struct{})}, nil
		})
	}()
	defer func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	}()
	if e = applyLease(client, c.quicSet, true, other); e != nil {
		t.Fatal(e)
	}
	defer applyLease(netip.Addr{}, c.quicSet, true)
	dial := func(client netip.Addr) *net.UDPConn {
		s, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 0)), net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination, 443)))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// A non-QUIC datagram to the same address must still reach its original socket.
	plain, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination, 443)))
	if err != nil {
		t.Fatal(err)
	}
	ordinary := dial(client)
	plain.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := ordinary.Write([]byte("ordinary")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, _, err := plain.ReadFromUDP(buf)
	plain.Close()
	ordinary.Close()
	if err != nil || string(buf[:n]) != "ordinary" {
		t.Fatalf("unrelated UDP intercepted: %v", err)
	}
	for i, header := range []string{"\xc3\x00\x00\x00\x01", "\xd1\x6b\x33\x43\xcf"} {
		s := dial([]netip.Addr{client, other}[i])
		defer s.Close()
		msg := initialPacket(header)
		for _, pkt := range [][]byte{msg, {0x41, 0x01, 0x13}} {
			s.SetDeadline(time.Now().Add(time.Second))
			if _, err := s.Write(pkt); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 1500)
			if n, err := s.Read(b); err != nil || string(b[:n]) != string(pkt) {
				t.Fatalf("UDP relay: %v, errors=%d sessions=%d", err, c.udpErrors.Load(), c.udpSessions.Load())
			}
		}
	}
	// An unselected client must be able to reach the original local UDP
	// socket, not the transparent listener. No relay session may be created.
	bypass := dial(unselected)
	defer bypass.Close()
	bypass.SetDeadline(time.Now().Add(150 * time.Millisecond))
	msg := initialPacket("\xc1\x00\x00\x00\x01")
	if _, e := bypass.Write(msg); e != nil {
		t.Fatal(e)
	}
	if _, e := bypass.Read(msg); !os.IsTimeout(e) {
		t.Fatal("unselected traffic intercepted", e)
	}
	if c.udpSessions.Load() != 2 {
		t.Fatal("flow isolation")
	}
}

type silentLink struct{ *loopLink }

func (l silentLink) Send([]byte) error { return nil }

func TestUnansweredUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := relayFixture(t)
		l := &loopLink{make(chan []byte, 2), make(chan struct{})}
		q := make(chan []byte, 1)
		done := make(chan error, 1)
		go func() {
			done <- c.udpSession(t.Context(), udpTuple{dest: netip.AddrPortFrom(ip, 443)}, q, nil, func(context.Context, netip.Addr) (packetLink, error) { return silentLink{l}, nil })
		}()
		synctest.Wait()
		time.Sleep(4 * time.Second)
		if c.udpUnanswered.Load() != 0 {
			t.Fatal("early timeout")
		}
		q <- []byte{1}
		synctest.Wait()
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		if c.udpSent.Load() != 1 || c.udpUnanswered.Load() != 1 {
			t.Fatal("retry extended unanswered session")
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

type controlEnd struct{ *loopLink }

func (l controlEnd) Receive(b []byte) ([]byte, error) {
	v, ok := <-l.data
	if !ok {
		return nil, netpath.ErrControlEOF
	}
	return b[:copy(b, v)], nil
}

type discardReply struct{}

func (discardReply) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) { return len(b), nil }

func TestControlClose(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reply   bool
		elapsed time.Duration
		idle    bool
	}{
		{"before-reply", false, time.Second, false},
		{"active", true, time.Second, false},
		{"idle", true, 12 * time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _ := relayFixture(t)
				link := controlEnd{&loopLink{make(chan []byte, 1), make(chan struct{})}}
				q := make(chan []byte, 1)
				done := make(chan error, 1)
				go func() {
					done <- c.udpSession(t.Context(), udpTuple{dest: netip.AddrPortFrom(ip, 443)}, q, discardReply{}, func(context.Context, netip.Addr) (packetLink, error) { return link, nil })
				}()
				if tc.reply {
					q <- []byte{1}
				}
				synctest.Wait()
				time.Sleep(tc.elapsed)
				// End the receive side independently from the local Close.
				close(link.data)
				err := <-done
				if (err == nil) != tc.idle || c.udpControlEOF.Load() != 1 || (c.udpIdleEOF.Load() == 1) != tc.idle {
					t.Fatal("wrong close classification", err)
				}
			})
		})
	}
}
