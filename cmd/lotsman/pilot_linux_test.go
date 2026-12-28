package main

import (
	"errors"
	"strings"
	"testing"
)

func TestPilotSafety(t *testing.T) {
	c := config{client: "192.168.1.2", listen: "0.0.0.0:18082", guarded: true, ingress: "br-lan", pilot: "example.org", sports: "40000-40007", destinations: "1.1.1.1"}
	for _, f := range []func(*config){func(v *config) { v.ingress = "bad;cmd" }, func(v *config) { v.sports = "1-65535" }, func(v *config) { v.destinations = "127.0.0.1" }, func(v *config) { v.pilot = "" }, func(v *config) { v.guarded = false }} {
		bad := c
		f(&bad)
		if _, err := pilotRules(bad); err == nil {
			t.Fatal("escaped scope")
		}
	}
	for _, fail := range []string{"", "rule add", "route add", "conflict"} {
		var calls []string
		undo, err := installPilot(c, func(input, bin string, args ...string) (string, error) {
			a := strings.Join(args, " ")
			calls = append(calls, a)
			if fail == "conflict" {
				return "104: other", nil
			}
			if fail != "" && strings.Contains(a, fail) {
				return "", errors.New("fail")
			}
			return "", nil
		})
		if fail == "" {
			if err != nil || undo() != nil || len(calls) != 9 {
				t.Fatal(calls)
			}
		} else if err == nil {
			t.Fatal("missing failure")
		}
		log := strings.Join(calls, "|")
		if strings.Contains(log, "rule del") != (fail == "") || strings.Contains(log, "route del") != (fail == "rule add" || fail == "") || strings.Contains(log, "delete table") != (fail != "conflict") {
			t.Fatal(calls)
		}
	}
}
