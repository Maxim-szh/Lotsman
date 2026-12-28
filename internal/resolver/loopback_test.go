package resolver

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// No external resolver, public DNS or router is required for this test.
func TestLocalFakeIP(t *testing.T) {
	sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := dns.Server{PacketConn: sock, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		ip := "198.18.0.9"
		if q.Question[0].Name == "bad.example.org." {
			ip = "192.0.2.1"
		}
		rr, err := dns.NewRR(q.Question[0].Name + " 60 IN A " + ip)
		if err != nil {
			t.Error(err)
			return
		}
		reply.Answer = []dns.RR{rr}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() {
		if err := srv.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("server startup timed out")
	}
	defer srv.Shutdown()
	s := resolver{fake: sock.LocalAddr().String()}
	s.routes.Store(&snapshot{exact: names{"demo.example.org": true, "bad.example.org": true}})
	for _, tc := range []struct {
		name    string
		typ     uint16
		answers int
	}{
		{"demo.example.org.", dns.TypeA, 1}, {"demo.example.org.", dns.TypeAAAA, 0},
		{"demo.example.org.", dns.TypeHTTPS, 0}, {"bad.example.org.", dns.TypeA, -1},
	} {
		q := new(dns.Msg).SetQuestion(tc.name, tc.typ)
		r := s.resolve(context.Background(), q)
		if tc.answers < 0 {
			if r != nil {
				t.Fatal("unexpected address accepted")
			}
			continue
		}
		if r == nil || len(r.Answer) != tc.answers {
			t.Fatal("wrong response")
		}
	}
}
