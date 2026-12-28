package resolver

import (
	"errors"
	"example.org/lotsman/internal/direct"
	"golang.org/x/net/publicsuffix"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type snapshot struct {
	deny         direct.List
	exact, roots names
}

func reserved(h string) bool {
	for _, suffix := range []string{".ru", ".su", ".xn--p1ai", ".internal", ".home", ".localhost", ".invalid"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

// Expansion is opt-in. Never infer ownership across a public or private suffix.
var sensitive = regexp.MustCompile("bank|banc|pay|card|financ|crypto|wallet|credit|broker|trade|market|shop|store|auth|login|secure|account|health|clinic|medic|gouv|gov|tax|identity|passport|mail|cloud|vpn|proxy|wireguard|insurance|invest|captcha|checkout|money|xn--|advert|analytics|telemetry|tracking|tracker|sponsor|(^|[.])(ads|adservice|metrics|pixel)[.-]")

func loadRoots(path string, exact names) (names, error) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "site-roots"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || len(data) > 16384 {
		return nil, invalid
	}
	roots := names{}
	for _, h := range strings.Fields(string(data)) {
		base, e := publicsuffix.EffectiveTLDPlusOne(h)
		_, icann := publicsuffix.PublicSuffix(h)
		if !exact[h] || e != nil || !icann || base != h || strings.Count(h, ".") != 1 || sensitive.MatchString(h) {
			return nil, invalid
		}
		roots[h] = true
	}
	return roots, nil
}
func (s *resolver) routed(h string) bool {
	n := s.routes.Load()
	if s.real || n == nil || direct.Protected(h) || n.deny.Matches(h) {
		return false
	}
	if n.exact[h] {
		return true
	}
	if len(n.roots) == 0 || len(h) > 253 || sensitive.MatchString(h) {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	base, e := publicsuffix.EffectiveTLDPlusOne(h)
	_, icann := publicsuffix.PublicSuffix(h)
	return e == nil && icann && n.roots[base] && n.exact[base]
}
