package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"example.org/lotsman/gate"
)

// The child gets a fresh anonymous network namespace. Refuse to configure
// anything unless it differs from the parent and contains only loopback.
func TestNamespace(t *testing.T) {
	if os.Getenv("LOTSMAN_NAMESPACE_TEST") != "1" {
		t.Skip("requires Linux network namespaces, nft and ip")
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Getenv("LOTSMAN_PARENT_NS")
	if original == "" {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestNamespace$", "-test.timeout=10s", "-test.v")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		cmd.Env = append(os.Environ(), "LOTSMAN_PARENT_NS="+parent)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("isolated child: %v %.600s", e, out)
		}
		t.Logf("%.300s", out)
		return
	}
	realParent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil || realParent != original || original == parent {
		t.Fatal("not isolated")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" || links[0].Flags&net.FlagUp != 0 {
		t.Fatal("unexpected namespace")
	}
	run := func(input string, command string, args ...string) {
		cmd := exec.Command(command, args...)
		cmd.Stdin = strings.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %.240s", command, err, out)
		}
	}
	run("", "ip", "link", "set", "lo", "up")
	run("", "ip", "addr", "add", "10.0.0.2/32", "dev", "lo")
	run("", "ip", "addr", "add", ip.String()+"/32", "dev", "lo")
	ln, err := listenTransparent("0.0.0.0:18082")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	run("table ip lab {\n chain pre {\n type filter hook prerouting priority mangle; policy accept;\n iifname \"lo\" ip saddr 10.0.0.2 ip daddr "+ip.String()+" tcp dport 443 tproxy to :18082 accept\n }\n}\n", "nft", "-f", "-")
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "verified") }))
	defer origin.Close()
	c := fixture(t)
	c.alternate = func(dst netip.Addr) gate.Dial {
		return func(ctx context.Context) (net.Conn, error) {
			if dst != ip {
				return nil, fmt.Errorf("wrong destination")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", origin.Listener.Addr().String())
		}
	}
	cfg := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	c.check = func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		if h != "example.com" {
			return true, gate.Inconclusive
		}
		conn, e := d(ctx)
		if e != nil {
			return false, gate.EarlyReset
		}
		defer conn.Close()
		v := cfg.Clone()
		v.ServerName = h
		return tls.Client(conn, v).HandshakeContext(ctx) == nil, gate.Inconclusive
	}
	go c.accept(ln, netip.MustParseAddr("10.0.0.2"))
	tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("10.0.0.2")}}
		return d.DialContext(ctx, "tcp4", ip.String()+":443")
	}}
	client := http.Client{Transport: tr, Timeout: 7 * time.Second}
	res, e := client.Get("https://example.com/")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, e := io.ReadAll(res.Body)
	if e != nil || string(body) != "verified" {
		t.Fatal("unexpected response")
	}
}
