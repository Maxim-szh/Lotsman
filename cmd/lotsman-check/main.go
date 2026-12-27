// lotsman-check evaluates one already filtered public hostname. It never
// resolves names, edits rules or decides whether to use the alternate path.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.org/lotsman/internal/netpath"
)

type result struct {
	kind, path string
	size       int
	prefix     []byte
}
type job struct {
	host                string
	addrs               []netip.Addr
	workers, dial, idle int
}

func parse(args []string) (job, bool) {
	var j job
	if len(args) < 5 || len(args) > 12 || !netpath.Hostname(args[0]) {
		return j, false
	}
	j.host = args[0]
	j.workers, _ = strconv.Atoi(args[1])
	j.dial, _ = strconv.Atoi(args[2])
	j.idle, _ = strconv.Atoi(args[3])
	if j.workers < 1 || j.workers > 4 || j.dial < 2 || j.dial > 9 || j.idle < 8 || j.idle > 14 {
		return j, false
	}
	seen := map[netip.Addr]bool{}
	for _, s := range args[4:] {
		ip, err := netip.ParseAddr(s)
		if err != nil || !netpath.Public(ip) || seen[ip] {
			return j, false
		}
		seen[ip] = true
		j.addrs = append(j.addrs, ip)
	}
	return j, true
}

type check func(context.Context, netip.Addr) (result, error)

func family(k string) string {
	switch k {
	case "timeout", "reset", "tls-stall":
		return "transport"
	case "partial", "truncated", "interrupted":
		return k
	}
	return ""
}

// Fill free slots immediately. A veto cancels running transfers, but do
// not return until their subprocesses have been reaped. Always use the
// first DNS address as reference for partial bodies, regardless of timing.
func (j job) run(parent context.Context, test check) (result, error) {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	type reply struct {
		i   int
		r   result
		err error
	}
	done := make(chan reply, len(j.addrs))
	defer func() { cancel(); wg.Wait() }()
	next := 0
	start := func() {
		i := next
		next++
		wg.Go(func() {
			r, err := test(ctx, j.addrs[i])
			done <- reply{i, r, err}
		})
	}
	if parent.Err() != nil {
		return result{}, parent.Err()
	}
	for range min(j.workers, len(j.addrs)) {
		start()
	}
	votes := make([]result, len(j.addrs))
	allReset := true
	group := ""
	for range votes {
		select {
		case <-parent.Done():
			return result{}, parent.Err()
		case v := <-done:
			if v.err != nil {
				return result{}, v.err
			}
			f := family(v.r.kind)
			if f == "" || (group != "" && f != group) {
				return result{}, nil
			}
			group = f
			votes[v.i] = v.r
			allReset = allReset && v.r.kind == "reset"
			if next < len(votes) && ctx.Err() == nil {
				start()
			}
		}
	}
	if parent.Err() != nil {
		return result{}, parent.Err()
	}
	first := votes[0]
	if group == "transport" {
		if len(votes) > 1 && !allReset {
			first.kind = group
		}
	} else {
		for _, v := range votes {
			if v.path != first.path || len(v.prefix) != 8192 || !bytes.Equal(v.prefix, first.prefix) ||
				v.size < first.size-4096 || v.size > first.size+4096 {
				return result{}, nil
			}
		}
	}
	return first, nil
}

func (r result) save() error { return r.saveAt(".") }
func (r result) saveAt(dir string) error {
	if len(r.prefix) == 0 {
		return nil
	}
	for name, b := range map[string][]byte{"prefix": r.prefix, "path": []byte(r.path + "\n"), "length": []byte(strconv.Itoa(r.size) + "\n")} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "queue" {
		if !queue(context.Background(), func(j job) check { return j.probe }, func(s string) { fmt.Println(s); os.Stdout.Close() }) {
			os.Exit(1)
		}
		return
	}
	// Read caller-supplied candidates over stdin, never through a shell.
	var line [1024]byte
	n, err := io.ReadFull(os.Stdin, line[:])
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		os.Exit(2)
	}
	j, ok := parse(strings.Fields(string(line[:n])))
	if !ok {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(31*((len(j.addrs)+j.workers-1)/j.workers))*time.Second)
	r, err := j.run(ctx, j.probe)
	cancel()
	// An expired comparison is inconclusive, never evidence of a failure.
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Println("veto")
		return
	}
	if err != nil || r.save() != nil {
		os.Exit(1)
	}
	if r.kind == "" {
		r.kind = "veto"
	}
	fmt.Println(r.kind)
}
