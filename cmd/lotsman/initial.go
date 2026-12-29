package main

import "encoding/binary"

// Decode only public framing fields (RFC 9000 sections 16 and 17.2.2).
// The packet number and payload are never inspected.
func quicLength(b []byte) (uint64, []byte, bool) {
	if len(b) == 0 {
		return 0, nil, false
	}
	n := 1 << (b[0] >> 6)
	if n > len(b) {
		return 0, nil, false
	}
	v := uint64(b[0] & 63)
	for _, x := range b[1:n] {
		v = v<<8 | uint64(x)
	}
	return v, b[n:], true
}

func initialQUIC(b []byte) bool {
	if len(b) < 1200 {
		return false
	}
	v := binary.BigEndian.Uint32(b[1:5])
	if !(b[0]&0xf0 == 0xc0 && v == 1 || b[0]&0xf0 == 0xd0 && v == 0x6b3343cf) {
		return false
	}
	b = b[5:]
	for range 2 {
		if len(b) == 0 || b[0] > 20 || int(b[0]) >= len(b) {
			return false
		}
		b = b[1+int(b[0]):]
	}
	token, rest, ok := quicLength(b)
	if !ok || token > uint64(len(rest)) {
		return false
	}
	size, payload, ok := quicLength(rest[token:])
	// A datagram may carry multiple packets.
	return ok && size >= 20 && size <= uint64(len(payload))
}
