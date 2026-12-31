package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"example.org/lotsman/internal/direct"
	"example.org/lotsman/internal/netpath"
)

// Explicitly delegated lab range. The default FakeIP range remains reserved.
var privateAliases = netip.MustParsePrefix("172.31.254.0/24")

type aliasPlan struct {
	Names    map[string]netip.Addr
	Reserved []netip.Prefix
}

func (p aliasPlan) valid() bool {
	if len(p.Names) == 0 || len(p.Names) > 32 || len(p.Reserved) == 0 {
		return false
	}
	seen := map[netip.Addr]bool{}
	for _, r := range p.Reserved {
		if !r.IsValid() || !r.Addr().Is4() || r.Overlaps(privateAliases) {
			return false
		}
	}
	for h, a := range p.Names {
		if !netpath.Hostname(h) || direct.Protected(h) || !privateAliases.Contains(a) || a.As4()[3] == 0 || a.As4()[3] == 255 || seen[a] {
			return false
		}
		seen[a] = true
	}
	return true
}

// Create a new inactive snapshot. Refuse to overwrite any existing assignments.
func stagePlan(dir string) error {
	if privateDir(dir) != nil {
		return os.ErrPermission
	}
	for _, f := range []string{"services.json", "aliases.json"} {
		if _, err := os.Lstat(filepath.Join(dir, f)); !os.IsNotExist(err) {
			return os.ErrExist
		}
	}
	read := func(name string) []string {
		path := filepath.Join(dir, name)
		if privateProfile(path) != nil {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		return strings.Fields(string(data))
	}
	names := read("names")
	slices.Sort(names)
	services := map[string]bool{}
	p := aliasPlan{Names: map[string]netip.Addr{}}
	for _, s := range read("reserved") {
		prefix, e := netip.ParsePrefix(s)
		if e != nil {
			return os.ErrInvalid
		}
		p.Reserved = append(p.Reserved, prefix.Masked())
	}
	next := privateAliases.Addr().Next()
	for _, h := range names {
		if services[h] {
			return os.ErrInvalid
		}
		services[h] = true
		p.Names[h] = next
		next = next.Next()
	}
	if !p.valid() {
		return os.ErrInvalid
	}
	if err := writePolicy(filepath.Join(dir, "aliases.json"), p); err != nil {
		return err
	}
	if err := writePolicy(filepath.Join(dir, "services.json"), services); err != nil {
		return err
	}
	fmt.Printf("staged=%d reserved=%d\n", len(names), len(p.Reserved))
	return nil
}

// Resolve using the independent real resolver, never the alias listener.
// A missing public record leaves the name on the ordinary path.
func (c *controller) plannedPairs(path string) (string, error) {
	var p aliasPlan
	if privateDir(filepath.Dir(path)) != nil || privateProfile(path) != nil {
		return "", os.ErrPermission
	}
	b, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(b, &p) != nil || !p.valid() {
		return "", os.ErrInvalid
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	limit := make(chan struct{}, 4)
	pairs := []string{}
	for h, a := range p.Names {
		if c.excluded(h) || c.protectedIP(a) {
			continue
		}
		limit <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			ips := c.lookupPublic(context.Background(), h)
			if len(ips) == 0 {
				time.Sleep(200 * time.Millisecond)
				ips = c.lookupPublic(context.Background(), h)
			}
			if len(ips) == 0 {
				return
			}
			mu.Lock()
			pairs = append(pairs, h+"="+a.String()+"@"+ips[0].String())
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(pairs) == 0 {
		return "", os.ErrInvalid
	}
	slices.Sort(pairs)
	return strings.Join(pairs, ","), nil
}

// An exact deny or any broader suffix always wins.
func (c *controller) allowedParent(h string, b direct.List) bool {
	if _, ok := c.parentOverrides.Load(h); !ok || b[h] {
		return false
	}
	_, parent, _ := strings.Cut(h, ".")
	_, zone, ok := strings.Cut(parent, ".")
	return ok && b[parent] && !b.Matches(zone)
}

func (c *controller) readOverrides(path string) error {
	if privateDir(filepath.Dir(path)) != nil || privateProfile(path) != nil {
		return os.ErrPermission
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	for _, h := range strings.Fields(string(data)) {
		if !c.manual[h] || !netpath.Hostname(h) || direct.Protected(h) {
			return os.ErrInvalid
		}
		c.parentOverrides.Store(h, true)
	}
	return nil
}
