package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestWatchNoRestartAndRecovery(t *testing.T) {
	dir := t.TempDir()
	if os.Chmod(dir, 0700) != nil {
		t.Fatal("dir")
	}
	if os.WriteFile(filepath.Join(dir, "transport.json"), []byte("private-fixture"), 0600) != nil {
		t.Fatal("write")
	}
	state := filepath.Join(dir, "status")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var attempts, health atomic.Int32
		step := func(stage, path string) error {
			switch stage {
			case "fetch":
				attempts.Add(1)
				if attempts.Load() == 1 {
					return os.ErrInvalid
				}
				return os.WriteFile(path, []byte("private-fixture"), 0600)
			case "check":
				return nil
			case "health":
				health.Add(1)
				return nil
			default:
				t.Error("unexpected restart")
				return os.ErrInvalid
			}
		}
		go func() {
			if err := watchFeed(ctx, dir, state, step); err != nil {
				t.Error(err)
			}
		}()
		synctest.Wait()
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if attempts.Load() != 1 || health.Load() != 0 {
			t.Fatal("initial failure")
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if attempts.Load() != 2 || health.Load() != 1 {
			t.Fatal("retry")
		}
		var b bytes.Buffer
		if feedMetrics(&b, state) != nil || bytes.Contains(b.Bytes(), []byte("fixture")) || !bytes.Contains(b.Bytes(), []byte("consecutive_errors 0")) {
			t.Fatal("metrics")
		}
		time.Sleep(5 * time.Hour)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatal("too frequent")
		}
	})
}
