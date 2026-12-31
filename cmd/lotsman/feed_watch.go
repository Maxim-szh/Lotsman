package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// This state belongs in tmpfs. Never include a URL, endpoint, or adapter error.
type feedSummary struct {
	Attempt, Success int64
	Failures         int
}

func (s *feedSummary) record(now time.Time, err error) time.Duration {
	s.Attempt = now.Unix()
	if err == nil {
		s.Success = s.Attempt
		s.Failures = 0
		return 6 * time.Hour
	}
	s.Failures = min(12, s.Failures+1)
	return min(time.Hour, 5*time.Minute<<min(s.Failures-1, 4))
}
func feedMetrics(w io.Writer, path string) error {
	if err := privateProfile(path); err != nil {
		return err
	}
	b, e := os.ReadFile(path)
	var s feedSummary
	if e != nil || json.Unmarshal(b, &s) != nil || s.Attempt <= 0 || s.Success < 0 || s.Failures < 0 {
		return os.ErrInvalid
	}
	_, e = fmt.Fprintf(w, "lotsman_feed_last_attempt_seconds %d\nlotsman_feed_last_success_seconds %d\nlotsman_feed_consecutive_errors %d\n", s.Attempt, s.Success, s.Failures)
	return e
}
func watchFeed(ctx context.Context, dir, state string, step feedStep) error {
	if err := privateDir(filepath.Dir(state)); err != nil {
		return err
	}
	if err := updateFeed(dir, "recover", step); err != nil {
		return err
	}
	var s feedSummary
	if privateProfile(state) == nil {
		b, err := os.ReadFile(state)
		if err == nil {
			var prev feedSummary
			if json.Unmarshal(b, &prev) == nil && prev.Success > 0 {
				s.Success = prev.Success
			}
		}
	}
	// Let network and clock settle after boot. Recovery above is immediate.
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			err := updateFeed(dir, "run", step)
			next := s.record(time.Now(), err)
			if e := writePolicy(state, &s); e != nil {
				return e
			}
			timer.Reset(next)
		}
	}
}
