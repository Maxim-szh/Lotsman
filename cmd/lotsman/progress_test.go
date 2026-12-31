package main

import (
	"net"
	"testing"
	"time"
)

func TestProbeProgress(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	p := progressBody{ReadCloser: a, conn: a, idle: 80 * time.Millisecond}
	a.SetReadDeadline(time.Now().Add(time.Second))
	go func() {
		time.Sleep(120 * time.Millisecond)
		b.Write(make([]byte, 12000))
		for range 3 {
			time.Sleep(35 * time.Millisecond)
			b.Write([]byte("x"))
		}
	}()
	buf := make([]byte, 12000)
	for range 4 {
		if _, err := p.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if _, err := p.Read(buf); !isTimeout(err) || time.Since(start) > 500*time.Millisecond {
		t.Fatal("missing idle deadline")
	}
}
