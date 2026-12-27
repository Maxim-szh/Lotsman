package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"example.org/lotsman/batch"
)

// The caller holds the routing lock. Only the two private slot directories
// are shared with it. An announcement follows a complete evidence write.
func queue(ctx context.Context, makeCheck func(job) check, ready func(string)) bool {
	slots := []string{"one", "two"}
	jobs := map[string]job{}
	for _, slot := range slots {
		raw, err := os.ReadFile(slot + "/request")
		if err != nil || len(raw) > 1024 {
			return false
		}
		j, ok := parse(strings.Fields(string(raw)))
		if !ok {
			return false
		}
		jobs[slot] = j
	}
	if jobs["one"].host == jobs["two"].host {
		return false
	}
	return batch.Run(ctx, slots, func(ctx context.Context, slot string) error {
		j := jobs[slot]
		other := "one"
		if slot == "one" {
			other = "two"
		}
		// Reserve capacity for both sites, even if the first is unresponsive.
		j.workers = min(j.workers, 4-min(2, len(jobs[other].addrs)))
		if len(jobs[other].addrs) == 1 && len(j.addrs) == 1 {
			j.workers = 1
		}
		ctx, cancel := context.WithTimeout(ctx, time.Duration(31*((len(j.addrs)+j.workers-1)/j.workers))*time.Second)
		defer cancel()
		start := time.Now()
		r, err := j.run(ctx, makeCheck(j))
		if err != nil {
			return err
		}
		if err = r.saveAt(slot); err != nil {
			return err
		}
		if r.kind == "" {
			r.kind = "veto"
		}
		if err = os.WriteFile(slot+"/times", []byte(fmt.Sprintf("3 %d\n", time.Since(start).Milliseconds())), 0600); err != nil {
			return err
		}
		return os.WriteFile(slot+"/result", []byte(fmt.Sprintf("%s %d %s\n", j.host, time.Now().Unix(), r.kind)), 0600)
	}, ready)
}
