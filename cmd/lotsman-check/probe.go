package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Keep the production TLS client during migration so a different ClientHello
// cannot create a routing vote. Never inherit proxy variables or curlrc.
const curlPath = "/usr/bin/curl"

var safePath = regexp.MustCompile("^/([a-zA-Z0-9][a-zA-Z0-9_/-]{0,94})?$")

func redirect(host, loc string) string {
	for _, prefix := range []string{"https://" + host + "/", "https://" + host + ":443/"} {
		if strings.HasPrefix(loc, prefix) {
			loc = loc[len(prefix)-1:]
			break
		}
	}
	if !safePath.MatchString(loc) || strings.Contains(loc, "//") {
		return ""
	}
	for _, v := range []string{"account", "login", "auth", "checkout"} {
		if strings.Contains(strings.ToLower(loc), v) {
			return ""
		}
	}
	return loc
}

type limited struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *limited) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		w.overflow = true
		return 0, io.ErrShortWrite
	}
	return w.buf.Write(p)
}

func finalHeader(raw []byte, code int) http.Header {
	// curl renders HTTP/2 status lines without a minor version.
	raw = bytes.ReplaceAll(raw, []byte("\nHTTP/2 "), []byte("\nHTTP/2.0 "))
	if bytes.HasPrefix(raw, []byte("HTTP/2 ")) {
		raw = append([]byte("HTTP/2.0 "), raw[7:]...)
	}
	in := bufio.NewReader(bytes.NewReader(raw))
	for {
		resp, err := http.ReadResponse(in, nil)
		if err != nil {
			return nil
		}
		if resp.StatusCode >= 100 && resp.StatusCode < 200 {
			continue
		}
		if resp.StatusCode != code {
			return nil
		}
		return resp.Header
	}
}

func classify(meta string, rc int, raw, body []byte, path string, elapsed time.Duration) (result, string) {
	fields := strings.Fields(meta)
	if len(fields) < 3 {
		return result{}, ""
	}
	code, err := strconv.Atoi(fields[0])
	if err != nil {
		return result{}, ""
	}
	if fields[0] == "000" && path == "/" && len(raw) == 0 && len(body) == 0 && fields[2] == "0.000000" {
		if rc == 28 && fields[1] == "0.000000" {
			return result{kind: "timeout"}, ""
		}
		connected, e := strconv.ParseFloat(fields[1], 64)
		if e == nil && connected > 0 {
			if rc == 28 {
				return result{kind: "tls-stall"}, ""
			}
			if rc == 35 && strings.Contains(strings.ToLower(meta), "connection reset by peer") {
				return result{kind: "reset"}, ""
			}
		}
		return result{}, ""
	}
	h := finalHeader(raw, code)
	if h == nil {
		return result{}, ""
	}
	switch code {
	case 301, 302, 307, 308:
		if rc == 0 && len(h.Values("Location")) == 1 {
			return result{}, h.Get("Location")
		}
	case 200:
		if len(h.Values("Content-Type")) != 1 || !strings.EqualFold(strings.TrimSpace(strings.SplitN(h.Get("Content-Type"), ";", 2)[0]), "text/html") ||
			len(h.Values("Cf-Mitigated")) != 0 || len(body) < 12000 || len(body) > 65536 ||
			elapsed >= 28*time.Second || bytes.Contains(bytes.ToLower(body), []byte("</html>")) {
			return result{}, ""
		}
		k := ""
		switch rc {
		case 28:
			k = "partial"
		case 18:
			k = "truncated"
		case 56:
			if strings.Contains(meta, "reset by peer") {
				k = "interrupted"
			}
		}
		if k != "" {
			return result{k, path, len(body), bytes.Clone(body[:8192])}, ""
		}
	}
	return result{}, ""
}

func (j job) probe(ctx context.Context, ip netip.Addr) (result, error) {
	return j.probeWith(ctx, ip, curlPath)
}
func (j job) probeWith(ctx context.Context, ip netip.Addr, client string) (result, error) {
	dir, err := os.MkdirTemp(".", ".check-")
	if err != nil {
		return result{}, err
	}
	defer os.RemoveAll(dir)
	path := "/"
	for hop := 0; hop < 3; hop++ {
		hdr := dir + "/headers"
		if err := os.WriteFile(hdr, nil, 0600); err != nil {
			return result{}, err
		}
		// Only the first 64 KiB can qualify as an interrupted page. Stop
		// receiving larger documents immediately, even when they later stall.
		body := limited{limit: 65536}
		meta := limited{limit: 2048}
		cmd := exec.CommandContext(ctx, client, "-q", "-4", "--proto", "=https", "--noproxy", "*",
			"--connect-timeout", strconv.Itoa(j.dial), "--max-time", "29", "--speed-time", strconv.Itoa(j.idle),
			"--speed-limit", "1", "--max-filesize", "3000000", "-s", "-D", hdr,
			"-w", "%{stderr}%{http_code} %{time_connect} %{time_appconnect} %{errormsg}",
			"--resolve", j.host+":443:"+ip.String(), "https://"+j.host+path)
		cmd.Env = []string{"LC_ALL=C"}
		cmd.Stdout = &body
		cmd.Stderr = &meta
		start := time.Now()
		runErr := cmd.Run()
		elapsed := time.Since(start)
		if ctx.Err() != nil {
			return result{}, ctx.Err()
		}
		if body.overflow || meta.overflow {
			return result{}, nil
		}
		rc := 0
		if runErr != nil {
			var exit *exec.ExitError
			if !errors.As(runErr, &exit) || exit.ExitCode() < 0 {
				return result{}, runErr
			}
			rc = exit.ExitCode()
		}
		f, err := os.Open(hdr)
		if err != nil {
			return result{}, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 65537))
		f.Close()
		if err != nil {
			return result{}, err
		}
		if len(raw) > 65536 {
			return result{}, nil
		}
		r, loc := classify(meta.buf.String(), rc, raw, body.buf.Bytes(), path, elapsed)
		if loc == "" {
			return r, nil
		}
		path = redirect(j.host, loc)
		if path == "" || path == "/" {
			return result{}, nil
		}
	}
	return result{}, nil
}
