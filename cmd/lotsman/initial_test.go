package main

import "testing"

func initialPacket(header string) []byte {
	b := make([]byte, 1200)
	copy(b, header)
	b[5] = 8
	b[14] = 0
	b[15] = 0
	b[16], b[17] = 0x44, 0x9e
	return b
}
func TestInitialFraming(t *testing.T) {
	for _, header := range []string{"\xc3\x00\x00\x00\x01", "\xd1\x6b\x33\x43\xcf"} {
		b := initialPacket(header)
		if !initialQUIC(b) || initialQUIC(b[:1199]) {
			t.Fatal("length")
		}
		for _, idx := range []int{0, 1, 5, 14, 15, 16} {
			b := initialPacket(header)
			b[idx] = 255
			if initialQUIC(b) {
				t.Fatal("invalid field", idx)
			}
		}
		b[15] = 3
		b[19] = 20
		if !initialQUIC(b) {
			t.Fatal("token and coalesced packet")
		}
		b[19] = 0
		if initialQUIC(b) {
			t.Fatal("empty packet")
		}
	}
	for _, b := range [][]byte{nil, {64}, {128, 0}, {192, 1, 2}} {
		if _, _, ok := quicLength(b); ok {
			t.Fatal("truncated integer")
		}
	}
}
