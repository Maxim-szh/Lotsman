package netpath

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Local fake SOCKS5 server. The destination appears only in the envelope.
func TestAssociate(t *testing.T) {
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	relay, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer relay.Close()
	deadline := time.Now().Add(4 * time.Second)
	relay.SetDeadline(deadline)
	done := make(chan bool, 1)
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(deadline)
		var buf [13]byte
		if _, e = io.ReadFull(c, buf[:3]); e != nil || string(buf[:3]) != "\x05\x01\x00" {
			return
		}
		c.Write([]byte{5, 0})
		if _, e = io.ReadFull(c, buf[:10]); e != nil || string(buf[:4]) != "\x05\x03\x00\x01" {
			return
		}
		r := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(r[8:], uint16(relay.LocalAddr().(*net.UDPAddr).Port))
		c.Write(r)
		n, addr, e := relay.ReadFrom(buf[:])
		if e != nil || n != 13 || string(buf[:]) != "\x00\x00\x00\x01\x01\x01\x01\x01\x01\xbbabc" {
			return
		}
		relay.WriteTo(buf[:], addr)
		buf[2] = 1
		relay.WriteTo(buf[:], addr)
		buf[2] = 0
		buf[4] = 2
		relay.WriteTo(buf[:], addr)
		<-done
	}()
	defer func() {
		if done != nil {
			close(done)
		}
	}()
	path, e := AlternateUDP(t.Context(), ln.Addr().String(), "", netip.MustParseAddr("1.1.1.1"))
	if e != nil {
		t.Fatal(e)
	}
	defer path.Close()
	path.data.SetReadDeadline(deadline)
	if e = path.Send([]byte("abc")); e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 64)
	if msg, e := path.Receive(b); e != nil || string(msg) != "abc" {
		t.Fatal(e)
	}
	for range 2 {
		if _, e = path.Receive(b); e != errDatagram {
			t.Fatal("accepted incorrect header", e)
		}
	}
	done <- true
	if _, err := path.Receive(b); err != ErrControlEOF {
		t.Fatal("missing SOCKS close", err)
	}
}
func TestUDPGuard(t *testing.T) {
	for _, ep := range []string{"127.0.0.1:80", "0.0.0.0:1080", "192.0.2.1:1080", ""} {
		if _, err := AlternateUDP(context.Background(), ep, "", netip.MustParseAddr("1.1.1.1")); err == nil {
			t.Fatal(ep)
		}
	}
	if _, err := AlternateUDP(t.Context(), "127.0.0.1:1080", "", netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Fatal("local")
	}
}
