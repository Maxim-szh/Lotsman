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

var extraLab func(*testing.T)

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
		ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestNamespace$", "-test.timeout=21s", "-test.v")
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
	checkClassifier(t)
	run := func(input string, command string, args ...string) {
		cmd := exec.Command(command, args...)
		cmd.Stdin = strings.NewReader(input)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %.750s", command, err, out)
		}
	}
	if template := os.Getenv("LOTSMAN_NFT_FIXTURE"); template != "" {
		run(template, "nft", "-c", "-f", "-")
	}
	run("", "ip", "link", "set", "lo", "up")
	for _, addr := range []string{"10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32", "198.19.255.1/32", "172.31.254.1/32"} {
		run("", "ip", "addr", "add", addr, "dev", "lo")
	}
	run("", "ip", "addr", "add", ip.String()+"/32", "dev", "lo")
	if template := os.Getenv("LOTSMAN_NFT_FIXTURE"); template != "" {
		// Packets injected over loopback reach input instead of forward.
		local := strings.ReplaceAll(template, "hook forward", "hook input")
		local = strings.ReplaceAll(local, "br-lan", "lo")
		// Both test endpoints are local to the same isolated namespace.
		local = strings.ReplaceAll(local, "fib daddr type != unicast return", "fib daddr type != local return")
		run(local, "nft", "-f", "-")
		testFreshTCP(t)
		testQUICPackets(t)
		testRelay(t)
		if extraLab != nil {
			extraLab(t)
		}
		run("", "nft", "delete", "table", "ip", "lotsman")
	}
	ln, err := listenTransparent("0.0.0.0:18082")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	run("table ip lotsman {\n set active { type ipv4_addr; flags timeout; }\n chain pre {\n type filter hook prerouting priority mangle; policy accept;\n iifname \"lo\" ip saddr @active ip daddr "+ip.String()+" tcp dport 443 tproxy to :18082 accept\n }\n}\n", "nft", "-f", "-")
	clientAddr := netip.MustParseAddr("10.0.0.2")
	stop, err := keepLease(t.Context(), clientAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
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

	stop()
	// A real direct listener must receive fresh connections after shutdown.
	normal, err := net.Listen("tcp4", ip.String()+":443")
	if err != nil {
		t.Fatal(err)
	}
	defer normal.Close()
	assertDirect := func() {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("10.0.0.2")}, Timeout: time.Second}
		conn, e := d.Dial("tcp4", normal.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		normal.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
		peer, e := normal.Accept()
		if e != nil {
			t.Fatal("direct path not restored", e)
		}
		peer.Close()
	}
	assertDirect()
	// Crash a dedicated lease owner without running its deferred cleanup.
	child := exec.CommandContext(t.Context(), "/proc/self/exe", "-test.run=^TestLeaseProcess$", "-test.timeout=10s")
	child.Env = append(os.Environ(), "LOTSMAN_LEASE_CHILD="+parent)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			child.Process.Kill()
			child.Wait()
		}
	}()
	active := false
	for range 30 {
		if exec.Command("nft", "get", "element", "ip", "lotsman", "active", "{", clientAddr.String(), "}").Run() == nil {
			active = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !active {
		t.Fatal("child did not acquire lease")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil || child.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("missing forced stop")
	}
	time.Sleep(6500 * time.Millisecond)
	assertDirect()
	// Simulate loss of the private table during a firewall reload.
	lost := make(chan struct{})
	release, err := keepTargets(t.Context(), clientAddr, nil, func() { close(lost) })
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	run("", "nft", "delete", "table", "ip", "lotsman")
	select {
	case <-lost:
	case <-time.After(4 * time.Second):
		t.Fatal("missing lease failure notification")
	}
	assertDirect()
}

// Called exclusively after TestNamespace verifies an isolated loopback.
func testQUICPackets(t *testing.T) {
	client := netip.MustParseAddr("10.0.0.2")
	ln, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 443)))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	send := func(header string, size int, want bool) {
		t.Helper()
		s, e := net.DialUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(client, 0)), ln.LocalAddr().(*net.UDPAddr))
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		buf := make([]byte, size)
		copy(buf, header)
		if _, e = s.Write(buf); e != nil {
			t.Fatal(e)
		}
		ln.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, e := ln.ReadFromUDP(make([]byte, 1500))
		if e != nil && !os.IsTimeout(e) {
			t.Fatal(e)
		}
		if (n == size) != want {
			t.Fatalf("header %x size %d received %d", header, size, n)
		}
	}
	v1 := "\xc2\x00\x00\x00\x01"
	v2 := "\xd1\x6b\x33\x43\xcf"
	send(v1, 1200, true)
	ctl := fixture(t)
	ctl.jobs = make(chan related, 2)
	if e := ctl.configureQUIC(config{guarded: true, client: client.String(), detect: true, quic: "example.com=" + ip.String()}); e != nil {
		t.Fatal(e)
	}
	if e := ctl.watchQUIC(t.Context(), true); e != nil {
		t.Fatal(e)
	}
	defer ctl.watchQUIC(context.Background(), false)
	if e := lease(client); e != nil {
		t.Fatal(e)
	}
	seen := map[netip.Addr]time.Time{}
	send(v1, 1199, true)
	if e := ctl.readHints(t.Context(), seen); e != nil || len(ctl.jobs) != 0 {
		t.Fatal("short datagram", e)
	}
	send(v2, 1200, true)
	send(v1, 1200, true)
	for range 2 {
		if e := ctl.readHints(t.Context(), seen); e != nil {
			t.Fatal(e)
		}
	}
	if len(ctl.jobs) != 1 || len(ctl.quicSet()) != 0 {
		t.Fatal("hint handling")
	}
	if job := <-ctl.jobs; !job.quic || job.pin != ip {
		t.Fatal("invalid job")
	}
	if err := updateLease(client, func() []netip.Addr { return []netip.Addr{ip} }); err != nil {
		t.Fatal(err)
	}
	send(v1, 1200, false)
	send(v2, 1200, false)
	send(v1, 1199, true)
	send("\xe0\x00\x00\x00\x01", 1200, true)
	send("\xc0\x00\x00\x00\x02", 1200, true)
	if err := updateLease(netip.Addr{}, func() []netip.Addr { return nil }); err != nil {
		t.Fatal(err)
	}
	send(v2, 1200, true)
}

// Exercise the shipped template, including activation with a live session.
func testFreshTCP(t *testing.T) {
	t.Helper()
	local, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip.AsSlice(), Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	ln, err := listenTransparent("0.0.0.0:18082")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	connect := func(src string, expected *net.TCPListener) (net.Conn, net.Conn) {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: time.Second}
		conn, e := d.Dial("tcp4", local.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { conn.Close() })
		expected.SetDeadline(time.Now().Add(time.Second))
		peer, e := expected.Accept()
		if e != nil {
			t.Fatal("unexpected TCP destination", e)
		}
		t.Cleanup(func() { peer.Close() })
		return conn, peer
	}
	old, peer := connect("10.0.0.2", local)
	defer old.Close()
	defer peer.Close()
	if err = applyLease(netip.MustParseAddr("10.0.0.2"), nil, false, netip.MustParseAddr("10.0.0.3")); err != nil {
		t.Fatal(err)
	}
	defer lease(netip.Addr{})
	for _, src := range []string{"10.0.0.2", "10.0.0.3", "10.0.0.4"} {
		target := ln.(*net.TCPListener)
		if src == "10.0.0.4" {
			target = local
		}
		a, b := connect(src, target)
		a.Close()
		b.Close()
	}
	old.SetDeadline(time.Now().Add(time.Second))
	peer.SetDeadline(time.Now().Add(time.Second))
	if _, e := old.Write([]byte("ok")); e != nil {
		t.Fatal(e)
	}
	var payload [2]byte
	if _, e := io.ReadFull(peer, payload[:]); e != nil || string(payload[:]) != "ok" {
		t.Fatal("interrupted old TCP session", e)
	}
}

func TestLeaseProcess(t *testing.T) {
	ns := os.Getenv("LOTSMAN_LEASE_CHILD")
	if ns == "" {
		t.Skip("only inside TestNamespace")
	}
	actual, err := os.Readlink("/proc/self/ns/net")
	links, e := net.Interfaces()
	if err != nil || e != nil || ns != actual || os.Getenv("LOTSMAN_PARENT_NS") == actual || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("outside isolated test")
	}
	stop, err := keepLease(t.Context(), netip.MustParseAddr("10.0.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	time.Sleep(8 * time.Second)
}
