package main

import (
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"example.org/lotsman/gate"
	"example.org/lotsman/internal/assets"
	"example.org/lotsman/internal/netpath"
	"example.org/lotsman/internal/relay"
	"golang.org/x/net/publicsuffix"
)

type relatedKey struct{}
type related struct {
	original netip.Addr
	early    bool
	quic     bool
	dial     gate.Dial
	host     string
	pin      netip.Addr
	source   *relay.Relay
}

func rootPeer(h string) string {
	if !netpath.Hostname(h) {
		return ""
	}
	base, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	if h == "www."+base {
		return base
	}
	if h == base && !strings.HasPrefix(h, "www.") {
		return "www." + base
	}
	return ""
}

func (c *controller) enqueuePeer(h string) {
	peer := rootPeer(h)
	if peer != "" && !c.excluded(peer) {
		select {
		case c.jobs <- related{host: peer}:
		default:
		}
	}
}

// A live direct stream, never a DNS request alone, can trigger a cutoff check.
// Keep the observed address pinned and revalidate it before probing.
func (c *controller) queueCut(host string, ip netip.Addr) { c.queuePinnedCut(host, ip, netip.Addr{}) }
func (c *controller) queuePinnedCut(host string, ip, original netip.Addr) {
	if !c.cut || !netpath.Public(ip) || c.excluded(host) {
		return
	}
	c.stats.update(host, func(e *evidence, n *counts) {
		now := time.Now().Unix()
		if e.LastBackup || e.Cuts < 1 || !recentCut(e.CutTime) || now-e.LastProbe < 30 {
			return
		}
		select {
		case c.jobs <- related{host: host, pin: ip, original: original}:
			e.LastProbe = now
			n.CutQueued++
		default:
			n.CutDropped++
		}
	})
}
func (c *controller) relatedWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case task := <-c.jobs:
			if c.excluded(task.host) || ctx.Err() != nil {
				continue
			}
			child, cancel := context.WithTimeout(context.WithValue(ctx, relatedKey{}, true), 16*time.Second)
			if task.source != nil {
				c.discover(child, task)
			} else {
				ips := c.resolve(child, task.host)
				if len(ips) > 0 {
					pin := ips[0]
					if task.quic {
						c.mu.Lock()
						conflict := c.quicConflict[task.pin] || c.dedicated[task.pin] != task.host
						c.mu.Unlock()
						if conflict || !slices.Contains(ips, task.pin) {
							cancel()
							continue
						}
						pin = task.pin
					} else if task.early {
						if !slices.Contains(ips, task.pin) || c.protectedIP(task.pin) {
							cancel()
							continue
						}
						pin = task.pin
					} else if task.pin.IsValid() {
						state := c.stats.get(task.host)
						if !slices.Contains(ips, task.pin) || len(ips) > 4 || state.Cuts < 1 || state.LastBackup || !recentCut(state.CutTime) {
							cancel()
							continue
						}
						// An idle keep-alive is not evidence on its own. Reproduce the
						// truncation independently before probing an alternate path.
						if state.Cuts == 1 {
							if !c.confirmIdle(child, task.host, task.pin, state) {
								cancel()
								continue
							}
							c.invalidate(task.host)
						}
						pin = task.pin
						// Reproduce against the actual peer, but prepare the original client key.
						if task.original.IsValid() && slices.Contains(ips, task.original) && !c.protectedIP(task.original) {
							pin = task.original
						}
					}
					r, e := c.target(task.host, ips, pin)
					if e == nil {
						c.checkedRelated.Add(1)
						_ = r.Prepare(child)
					}
				}
			}
			cancel()
		}
	}
}

// Inspect only a separate public GET /. Never follow redirects, replay
// cookies or request third-party hosts just because they appeared in HTML.
func (c *controller) discover(ctx context.Context, t related) {
	if !t.source.BackupActive() || !netpath.Public(t.pin) {
		return
	}
	valid := false
	for _, a := range c.resolve(ctx, t.host) {
		if a == t.pin {
			valid = true
		}
	}
	if !valid || !t.source.BackupActive() {
		return
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != t.host+":443" || !t.source.BackupActive() {
				return nil, net.ErrClosed
			}
			if t.dial == nil {
				return nil, net.ErrClosed
			}
			return t.dial(ctx)
		}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+t.host+"/", nil)
	if err != nil {
		return
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	typ, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || typ != "text/html" || resp.StatusCode != 200 || resp.Header.Get("Cf-Mitigated") != "" || resp.Header.Get("Content-Encoding") != "" || resp.ContentLength > 2<<20 {
		return
	}
	c.dependencies(t.host, resp.Body)
}
func (c *controller) dependencies(parent string, r io.Reader) {
	base, err := publicsuffix.EffectiveTLDPlusOne(parent)
	if err != nil || c.excluded(parent) {
		return
	}
	var out strings.Builder
	limit := &io.LimitedReader{R: r, N: (2 << 20) + 1}
	if assets.Extract(limit, &out) != nil || limit.N == 0 {
		return
	}
	n := 0
	for _, h := range strings.Fields(out.String()) {
		if h == parent || h == rootPeer(parent) || !netpath.Hostname(h) {
			continue
		}
		c.discovered.Add(1)
		site, e := publicsuffix.EffectiveTLDPlusOne(h)
		if e != nil || (site != base && !c.cdn[h]) || c.excluded(h) || n >= 3 {
			continue
		}
		select {
		case c.jobs <- related{host: h}:
			n++
		default:
			return
		}
	}
}

// A reset before the first full response is a hint, never a routing decision.
// The worker must still revalidate DNS and run the complete comparison.
func (c *controller) earlyReset(host string, ip netip.Addr) {
	if !c.cut || !netpath.Public(ip) || c.protectedIP(ip) || c.excluded(host) {
		return
	}
	c.stats.update(host, func(e *evidence, n *counts) {
		now := time.Now().Unix()
		if now-e.LastEarly < 10 {
			return
		}
		select {
		case c.jobs <- related{host: host, pin: ip, early: true}:
			e.LastEarly = now
			n.CutQueued++
		default:
			n.CutDropped++
		}
	})
}
