package resolver

import (
	"bytes"
	"context"
	"github.com/miekg/dns"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReload(t *testing.T) {
	s := resolver{path: filepath.Join(t.TempDir(), "domains")}
	for _, val := range []string{"sample.test", "test.local", "sample.lan", "example.org\nexample.org", "broken!", "xn--other.org", "", "www.sample.test"} {
		if err := os.WriteFile(s.path, []byte(val), 0600); err != nil {
			t.Fatal(err)
		}
		err := s.reload()
		valid := val == "sample.test" || val == "www.sample.test"
		if (err == nil) != valid {
			t.Fatal(val)
		}
		if val != "www.sample.test" && !s.routes.Load().exact["sample.test"] {
			t.Fatal("lost previous set")
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestDoH(t *testing.T) {
	for _, bad := range []bool{false, true} {
		client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(req.Body)
			q := new(dns.Msg)
			if q.Unpack(b) != nil || q.Id != 0 {
				return nil, invalid
			}
			r := new(dns.Msg).SetReply(q)
			if bad {
				r.Question[0].Name = "wrong.test."
			}
			a, _ := dns.NewRR("sample.test. 3600 IN A 1.1.1.1")
			r.Answer = []dns.RR{a}
			data, _ := r.Pack()
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/dns-message"}}, Body: io.NopCloser(bytes.NewReader(data))}, nil
		})}
		s := resolver{clients: []*http.Client{client}, urls: []string{"https://example.org/dns-query"}}
		s.routes.Store(&snapshot{exact: names{"www.sample.test": true}})
		q := new(dns.Msg)
		q.SetQuestion("sample.test.", dns.TypeA)
		q.Id = 431
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		r := s.resolve(ctx, q)
		cancel()
		if bad && r != nil {
			t.Fatal("bad answer accepted")
		}
		if !bad && (r == nil || r.Id != 431 || r.Answer[0].Header().Ttl != 3600) {
			t.Fatal("answer mismatch")
		}
	}
}
func TestBootstrap(t *testing.T) {
	for _, ip := range []string{"10.0.0.1", "127.0.0.1", "100.64.0.1", "::1", "198.18.0.5", "169.254.169.254"} {
		if public(net.ParseIP(ip)) {
			t.Fatal(ip)
		}
	}
	if !public(net.ParseIP("1.1.1.1")) {
		t.Fatal("public")
	}
}

func TestDeepExactDependency(t *testing.T) {
	s := resolver{path: filepath.Join(t.TempDir(), "domains")}
	const h = "a.b.c.d.example.org"
	for _, v := range []string{h, "x." + h, "a.b.c.d.example.arpa"} {
		if err := os.WriteFile(s.path, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		if (s.reload() == nil) != (v == h) || !s.routed(h) || s.routed("b.c.d.example.org") || s.routed("x."+h) {
			t.Fatalf("bad route after %s", v)
		}
	}
}
