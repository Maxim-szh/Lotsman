// Lotsman selects an upstream independently for each requested HTTPS name.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
	"golang.org/x/net/netutil"
	"golang.org/x/net/publicsuffix"
)

type config struct{ listen, client, device, socks, direct, a, b, exclude string }

func (cfg config) build() (*controller, error) {
	invalid := errors.New("invalid policy or transport")
	if (cfg.device == "") == (cfg.socks == "") || cfg.device != "" && cfg.device == cfg.direct || cfg.socks != "" && (!netpath.Loopback(cfg.socks) || cfg.socks == cfg.listen) {
		return nil, invalid
	}
	if !netpath.Hostname(cfg.a) || !netpath.Hostname(cfg.b) {
		return nil, invalid
	}
	a, e := publicsuffix.EffectiveTLDPlusOne(cfg.a)
	b, f := publicsuffix.EffectiveTLDPlusOne(cfg.b)
	if e != nil || f != nil || a == b {
		return nil, invalid
	}
	if cfg.client == "" {
		if !netpath.Loopback(cfg.listen) {
			return nil, invalid
		}
	} else {
		ip, err := netip.ParseAddr(cfg.client)
		addr, ae := netip.ParseAddrPort(cfg.listen)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || ae != nil || !addr.Addr().Is4() || !addr.Addr().IsUnspecified() || addr.Port() < 1024 {
			return nil, invalid
		}
	}
	d := &net.Dialer{Timeout: 2500 * time.Millisecond}
	if netpath.Bind(d, cfg.direct) != nil || netpath.Bind(&net.Dialer{}, cfg.device) != nil {
		return nil, invalid
	}
	// Never classify local saturation as a network outage.
	slots := make(chan struct{}, 12)
	limitedCheck := func(ctx context.Context, h string, d gate.Dial) (bool, gate.Failure) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			return checkTLS(ctx, h, d)
		default:
			return false, gate.Inconclusive
		}
	}
	c := &controller{lookup: net.DefaultResolver.LookupNetIP, controls: [2]string{cfg.a, cfg.b}, check: limitedCheck,
		direct: func(ip netip.Addr) gate.Dial { return netpath.DialIP(d, ip) },
		alternate: func(ip netip.Addr) gate.Dial {
			return func(ctx context.Context) (net.Conn, error) {
				dial, err := netpath.Alternate(cfg.socks, cfg.device, ip)
				if err != nil {
					return nil, err
				}
				return dial(ctx)
			}
		}}
	if cfg.exclude != "" {
		for _, s := range strings.Split(cfg.exclude, ",") {
			if !netpath.Hostname(s) {
				return nil, invalid
			}
			c.exclude = append(c.exclude, s)
		}
	}
	return c, nil
}

func (c *controller) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Connection", "close")
	h, port, e := net.SplitHostPort(q.RequestURI)
	if e != nil || port != "443" || !netpath.PublicName(h) || q.RequestURI != h+":443" || q.Host != q.RequestURI || q.Method != http.MethodConnect || q.ProtoMajor != 1 || q.ContentLength != 0 || len(q.TransferEncoding) > 0 {
		http.Error(w, "denied", 403)
		return
	}
	ips := c.resolve(q.Context(), h)
	if len(ips) == 0 {
		http.Error(w, "no public address", 502)
		return
	}
	if c.excluded(h) {
		relay.ServeTunnel(w, q, c.direct(ips[0]))
		return
	}
	r, err := c.target(h, ips, ips[0])
	if err != nil {
		http.Error(w, "unavailable", 502)
		return
	}
	r.ServeHTTP(w, q)
}

const version = "v0.1.5-beta"

func run() error {
	showVersion := flag.Bool("version", false, "print Lotsman version and exit")
	var cfg config
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:18082", "loopback CONNECT address or 0.0.0.0:port for Linux TPROXY")
	flag.StringVar(&cfg.client, "tproxy-client", "", "enable Linux TPROXY for one private IPv4 client")
	flag.StringVar(&cfg.device, "vpn-interface", "", "existing Linux tunnel device")
	flag.StringVar(&cfg.direct, "direct-interface", "", "optional physical device for direct connections")
	flag.StringVar(&cfg.socks, "socks", "", "local SOCKS5 address without credentials")
	flag.StringVar(&cfg.a, "control-a", "", "first independent HTTPS control")
	flag.StringVar(&cfg.b, "control-b", "", "second independent HTTPS control")
	flag.StringVar(&cfg.exclude, "direct-only", "", "comma-separated public suffixes to keep direct")
	flag.Parse()
	if *showVersion {
		fmt.Println("Lotsman", version)
		return nil
	}
	if flag.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	c, err := cfg.build()
	if err != nil {
		return err
	}
	if cfg.client != "" {
		return c.transparent(cfg)
	}
	ln, err := net.Listen("tcp4", cfg.listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	srv := http.Server{Handler: c, ReadHeaderTimeout: 4 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	return srv.Serve(netutil.LimitListener(ln, 32))
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Lotsman stopped. Check flags, interfaces and listener.")
		os.Exit(1)
	}
}
