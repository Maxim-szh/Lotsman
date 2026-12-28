package gate

import (
	"context"
	"testing"
	"time"
)

func TestLeasePromotion(t *testing.T) {
	for _, test := range []string{"good", "control", "recovered", "alternate", "expired", "revoke", "changed"} {
		t.Run(test, func(t *testing.T) {
			now := time.Now()
			g := New("example.org", func() bool { return true })
			g.now = func() time.Time { return now }
			p := valid()
			if !g.confirm(t.Context(), "example.org", p, 0) {
				t.Fatal("temporary route")
			}
			if !g.until.Equal(now.Add(5 * time.Minute)) {
				t.Fatal("wrong lease")
			}
			switch test {
			case "control":
				p.Controls[1] = func(context.Context) bool { return false }
			case "recovered":
				p.Direct = func(context.Context) Failure { return Inconclusive }
			case "alternate":
				p.Alternate = func(context.Context) bool { return false }
			case "changed":
				p.Direct = func(context.Context) Failure { return TLSStall }
			}
			promote := g.Promotion("example.org", p)
			if test == "revoke" {
				g.Revoke()
			}
			if test == "expired" {
				now = now.Add(5 * time.Minute)
			}
			until := now.Add(time.Hour)
			if promote(t.Context(), until) != (test == "good") {
				t.Fatal("promotion")
			}
			if promote(t.Context(), until.Add(time.Hour)) {
				t.Fatal("reused decision")
			}
			if g.Active("example.org") != (test == "changed" || test == "good") {
				t.Fatal("temporary lease decision")
			}
			now = now.Add(6 * time.Minute)
			if g.Active("example.org") != (test == "good") {
				t.Fatal("expiry")
			}
		})
	}
}
