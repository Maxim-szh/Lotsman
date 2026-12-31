package netpath

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// PacketPath is one connected UDP flow. Only one reader and one writer
// may run concurrently. No destination is taken from client payloads.
type PacketPath struct {
	controlEOF atomic.Bool
	data       net.Conn
	control    net.Conn
	header     [10]byte
}

// ErrControlEOF signals a clean close of the SOCKS5 control stream.
var ErrControlEOF = errors.New("SOCKS control stream ended")

var errDatagram = errors.New("invalid UDP path")

func AlternateUDP(ctx context.Context, socks, device string, ip netip.Addr) (*PacketPath, error) {
	if !Public(ip) || (socks == "") == (device == "") {
		return nil, errDatagram
	}
	dst := netip.AddrPortFrom(ip, 443)
	d := net.Dialer{Timeout: 2 * time.Second}
	if device != "" {
		if err := Bind(&d, device); err != nil {
			return nil, err
		}
		c, err := d.DialContext(ctx, "udp4", dst.String())
		if err != nil {
			return nil, err
		}
		return &PacketPath{data: c}, nil
	}
	if !Loopback(socks) {
		return nil, errDatagram
	}
	ctl, err := d.DialContext(ctx, "tcp4", socks)
	if err != nil {
		return nil, err
	}
	p, err := associate(ctx, ctl, dst)
	if err != nil {
		ctl.Close()
		return nil, err
	}
	go func() {
		var b [1]byte
		n, e := ctl.Read(b[:])
		if n == 0 && errors.Is(e, io.EOF) {
			p.controlEOF.Store(true)
		}
		p.Close()
	}()
	return p, nil
}

// RFC 1928 UDP ASSOCIATE, IPv4 only. Restrict the relay to the local
// SOCKS server. Reject redirects to other hosts and privileged ports.
func associate(ctx context.Context, ctl net.Conn, dst netip.AddrPort) (*PacketPath, error) {
	stop := context.AfterFunc(ctx, func() { ctl.Close() })
	defer stop()
	if err := ctl.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	var reply [10]byte
	if _, e := ctl.Write([]byte{5, 1, 0}); e != nil {
		return nil, e
	}
	if _, e := io.ReadFull(ctl, reply[:2]); e != nil || reply[0] != 5 || reply[1] != 0 {
		return nil, errDatagram
	}
	if _, e := ctl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
		return nil, e
	}
	if _, e := io.ReadFull(ctl, reply[:]); e != nil || reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 1 {
		return nil, errDatagram
	}
	relay := netip.AddrFrom4([4]byte(reply[4:8]))
	server := ctl.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	port := binary.BigEndian.Uint16(reply[8:])
	if !server.IsLoopback() || (!relay.IsUnspecified() && relay != server) || port < 1024 {
		return nil, errDatagram
	}
	if err := ctl.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	data, err := (&net.Dialer{}).DialContext(ctx, "udp4", netip.AddrPortFrom(server, port).String())
	if err != nil {
		return nil, err
	}
	p := &PacketPath{data: data, control: ctl}
	p.header[3] = 1
	copy(p.header[4:8], dst.Addr().AsSlice())
	binary.BigEndian.PutUint16(p.header[8:], dst.Port())
	return p, nil
}
func (p *PacketPath) Close() {
	p.data.Close()
	if p.control != nil {
		p.control.Close()
	}
}
func (p *PacketPath) Send(b []byte) error {
	if len(b) == 0 || len(b) > 65507-10 {
		return errDatagram
	}
	if p.control != nil {
		b = append(p.header[:], b...)
	}
	if err := p.data.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	n, e := p.data.Write(b)
	if e == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return e
}
func (p *PacketPath) Receive(buf []byte) ([]byte, error) {
	n, err := p.data.Read(buf)
	if errors.Is(err, net.ErrClosed) && p.controlEOF.Load() {
		return nil, ErrControlEOF
	}
	if err != nil {
		return nil, err
	}
	if n == 0 || n == len(buf) {
		return nil, errDatagram
	}
	if p.control == nil {
		return buf[:n], nil
	}
	if n <= 10 || [10]byte(buf[:10]) != p.header {
		return nil, errDatagram
	}
	return buf[10:n], nil
}

// InvalidDatagram reports framing failures without exposing a datagram.
func InvalidDatagram(err error) bool { return errors.Is(err, errDatagram) }
