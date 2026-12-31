package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFeedTransaction(t *testing.T) {
	for _, mode := range []string{"dry", "run", "check", "restart", "health", "recover", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			live := filepath.Join(dir, "transport.json")
			write := func(p, s string) {
				if err := os.WriteFile(p, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(live, "old")
			if mode == "recover" {
				write(filepath.Join(dir, "previous.json"), "old")
				write(live, "new")
			}
			action := mode
			if mode == "restart" || mode == "health" || mode == "check" {
				action = "run"
			}
			calls := 0
			err := updateFeed(dir, action, func(stage, p string) error {
				calls++
				if stage == "fetch" {
					write(p, "new")
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				if stage == mode && string(b) == "new" {
					return os.ErrInvalid
				}
				if mode == "dry" && (stage == "restart" || stage == "health") {
					t.Fatal("dry activated")
				}
				return nil
			})
			success := mode == "run" || mode == "dry" || mode == "recover"
			if (err == nil) != success || mode == "unknown" && calls != 0 {
				t.Fatal(err, calls)
			}
			b, err := os.ReadFile(live)
			want := "old"
			if mode == "run" {
				want = "new"
			}
			if err != nil || string(b) != want {
				t.Fatal("unexpected active profile")
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 1 {
				t.Fatal("leftover profile")
			}
		})
	}
}

func TestPrepareTransport(t *testing.T) {
	for _, state := range []string{"empty", "live", "pending", "reject"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			live := filepath.Join(dir, "transport.json")
			if state == "live" || state == "pending" {
				file := live
				if state == "pending" {
					file = filepath.Join(dir, "previous.json")
				}
				if err := os.WriteFile(file, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			step := func(stage, path string) error {
				calls++
				switch stage {
				case "fetch":
					return os.WriteFile(path, []byte("test-profile"), 0600)
				case "check":
					if state == "reject" {
						return os.ErrInvalid
					}
					return nil
				default:
					t.Fatal("unexpected service activation")
					return os.ErrInvalid
				}
			}
			err := updateFeed(dir, "prepare", step)
			if (err == nil) != (state == "empty") {
				t.Fatal("unexpected result", err)
			}
			data, e := os.ReadFile(live)
			switch state {
			case "empty":
				if e != nil || string(data) != "test-profile" || calls != 2 || updateFeed(dir, "prepare", step) == nil || calls != 2 {
					t.Fatal("unsafe initialization")
				}
			case "live":
				if string(data) != "existing" || calls != 0 {
					t.Fatal("replaced")
				}
			default:
				if !os.IsNotExist(e) {
					t.Fatal("published unexpectedly")
				}
			}
		})
	}
}
