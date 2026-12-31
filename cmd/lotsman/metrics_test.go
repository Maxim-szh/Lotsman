package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrivateMetrics(t *testing.T) {
	c := fixture(t)
	c.stats.total.Backup = 11
	c.aliasRebound.Add(2)
	data, e := json.Marshal(c.api(request{Method: "status"}))
	var out strings.Builder
	if e != nil || writeMetrics(&out, data) != nil || !strings.Contains(out.String(), "lotsman_aliases_rebound_total 2\n") || !strings.Contains(out.String(), "lotsman_backup_total 11\n") {
		t.Fatal("missing metrics")
	}
	for _, bad := range []string{"{}", `{"invalid":true}`, `{"counts":{},"exit_count":99,"timeout_ms":1}`} {
		out.Reset()
		if writeMetrics(&out, []byte(bad)) == nil || out.Len() != 0 {
			t.Fatal("bad status exposed")
		}
	}
	if writeMetrics(&out, []byte(`{"counts":{},"exit_count":2,"timeout_ms":500,"host":"secret.example.org"}`)) != nil || strings.Contains(out.String(), "example.org") {
		t.Fatal("unexpected output")
	}
}
