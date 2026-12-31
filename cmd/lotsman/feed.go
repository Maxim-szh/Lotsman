package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// The local, trusted adapter renders transport data. No subscription content
// is interpreted as commands or passed as arguments to child processes.
type feedStep func(stage, path string) error

var feedRoot = "/etc/lotsmanctl"

func feedCommand(stage, path string) error {
	adapter := filepath.Join(feedRoot, "transport-adapter")
	if privateDir(feedRoot) != nil || privateProfile(adapter) != nil {
		return os.ErrPermission
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, adapter, stage, path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	return cmd.Run()
}

func privateProfile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() < 2 || st.Size() > 1<<20 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return os.ErrInvalid
	}
	return nil
}

func updateFeed(dir, action string, step feedStep) error {
	if action != "dry" && action != "run" && action != "recover" && action != "prepare" {
		return os.ErrInvalid
	}
	if err := privateDir(dir); err != nil {
		return err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	live := filepath.Join(dir, "transport.json")
	pending := filepath.Join(dir, "previous.json")
	if action == "prepare" {
		for _, path := range []string{live, pending} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				return os.ErrExist
			}
		}
	}
	rollback := func() error {
		if err := privateProfile(pending); err != nil {
			return err
		}
		restore := filepath.Join(dir, "restore.tmp")
		if err := os.Remove(restore); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Link(pending, restore); err != nil {
			return err
		}
		defer os.Remove(restore)
		if err := os.Rename(restore, live); err != nil {
			return err
		}
		if err := step("restart", live); err != nil {
			return err
		}
		if err := step("health", live); err != nil {
			return err
		}
		return os.Remove(pending)
	}
	if _, err := os.Lstat(pending); err == nil {
		if action == "dry" {
			return os.ErrExist
		}
		if err := rollback(); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if action == "recover" {
		return nil
	}
	tmp, err := os.MkdirTemp(dir, ".feed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	candidate := filepath.Join(tmp, "candidate.json")
	if err = step("fetch", candidate); err != nil {
		return err
	}
	if err = privateProfile(candidate); err != nil {
		return err
	}
	if err = step("check", candidate); err != nil || action == "dry" {
		return err
	}
	if action == "prepare" {
		// Never activate, overwrite an existing profile, or run recovery here.
		if err := privateProfile(candidate); err != nil {
			return err
		}
		return os.Link(candidate, live)
	}
	if err = privateProfile(live); err != nil {
		return err
	}
	before, err := os.ReadFile(live)
	if err != nil {
		return err
	}
	after, err := os.ReadFile(candidate)
	if err != nil {
		return err
	}
	if bytes.Equal(before, after) {
		return step("health", live)
	}
	if err = os.Link(live, pending); err != nil {
		return err
	}
	if err = os.Rename(candidate, live); err != nil {
		os.Remove(pending)
		return err
	}
	if err = step("restart", live); err == nil {
		err = step("health", live)
	}
	if err == nil {
		err = os.Remove(pending)
	}
	if err != nil {
		return errors.Join(err, rollback())
	}
	return nil
}
