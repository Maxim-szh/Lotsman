// Package direct reads the local, operator-maintained DNS suffix exceptions.
package direct

import (
	"bufio"
	"errors"
	"os"
	"regexp"
	"strings"
)

type List map[string]bool

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var invalid = errors.New("invalid or empty direct-only file")

func Read(path string) (List, error) {
	if path == "" {
		return nil, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, invalid
	}
	out := List{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		raw, _, _ := strings.Cut(sc.Text(), "#")
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		h := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(raw), "*."), ".")
		if len(h) > 253 || len(out) >= 16384 {
			return nil, invalid
		}
		for _, l := range strings.Split(h, ".") {
			if !label.MatchString(l) {
				return nil, invalid
			}
		}
		out[h] = true
	}
	if sc.Err() != nil || len(out) == 0 {
		return nil, invalid
	}
	return out, nil
}
func (l List) Matches(h string) bool {
	if len(l) == 0 {
		return false
	}
	for {
		if l[h] {
			return true
		}
		_, suffix, ok := strings.Cut(h, ".")
		if !ok {
			return false
		}
		h = suffix
	}
}

// Protected is the minimum policy shared by DNS and the TCP controller.
// Callers pass lower-case names without a trailing dot. Labels cannot
// identify every sensitive service. Operators supply their own suffix list.
func Protected(host string) bool {
	for {
		head, rest, more := strings.Cut(host, ".")
		switch head {
		case "bank", "banking", "onlinebank", "internetbank", "gov", "gosuslugi", "payment", "payments", "checkout":
			return true
		}
		if !more {
			switch head {
			case "ru", "su", "xn--p1ai", "internal", "home", "localhost", "local", "lan", "arpa", "invalid":
				return true
			}
			return false
		}
		host = rest
	}
}
