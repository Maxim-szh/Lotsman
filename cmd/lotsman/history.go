package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"example.org/lotsman/gate"
)

type evidence struct {
	Healthy      string `json:",omitempty"`
	HealthyUntil int64  `json:",omitempty"`
	Service      string `json:",omitempty"`
	LastEarly    int64  `json:"-"`
	LastProbe    int64  `json:"-"`
	CutTime      int64  `json:"-"`
	Confirmed    string `json:",omitempty"`
	Expires      int64  `json:",omitempty"`
	LastBackup   bool
	Seen         int64
	Score        int
	Reason       string
	Route        string
	DecisionMS   int64
	LastKB       int64
	Cuts         int
}
type counts struct {
	DNSRechecks, DNSRecovered, BodyIdle, BodyReset, BodyVerified, BodyUnconfirmed uint64
	DirectExcluded, DirectNoName, DirectDNSMismatch                               uint64
	Promoted, TemporaryOnly, PromotionRejected, TargetReuse, TargetMiss           uint64
	CutQueued, CutDropped                                                         uint64
	QueueVeto, DNSVeto, ControlVeto, BackupVeto                                   uint64
	Direct, Backup, Failed, Resets, Timeouts, TLSStalls, Cuts, Repeated, Checks   uint64
}
type history struct {
	sync.Mutex
	entries      map[string]evidence
	total        counts
	latency      time.Duration
	samples      int
	recent       [5]time.Duration
	dirty        bool
	persistError bool
}

func keyOf(h string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(h))) }
func (m *history) prune(now time.Time) {
	for id, e := range m.entries {
		if e.Expires <= now.Unix() && e.Service != "" {
			e.Service = ""
			m.entries[id] = e
			m.dirty = true
		}
		if (max(e.HealthyUntil, e.Expires) <= now.Unix() && e.Seen < now.Add(-7*24*time.Hour).Unix()) || e.Seen > now.Unix()+60 {
			delete(m.entries, id)
			m.dirty = true
		}
	}
}
func (m *history) update(h string, fn func(*evidence, *counts)) {
	m.Lock()
	defer m.Unlock()
	if m.entries == nil {
		m.entries = make(map[string]evidence)
	}
	id := keyOf(h)
	e, found := m.entries[id]
	if !found && len(m.entries) >= 512 {
		var oldest string
		for k, v := range m.entries {
			if oldest == "" || max(v.Seen, v.Expires) < max(m.entries[oldest].Seen, m.entries[oldest].Expires) {
				oldest = k
			}
		}
		delete(m.entries, oldest)
	}
	fn(&e, &m.total)
	e.Seen = time.Now().Unix()
	m.entries[id] = e
	m.dirty = true
}
func (m *history) get(h string) evidence {
	m.Lock()
	defer m.Unlock()
	e := m.entries[keyOf(h)]
	if max(e.HealthyUntil, e.Expires) <= time.Now().Unix() && time.Since(time.Unix(e.Seen, 0)) > 7*24*time.Hour {
		return evidence{}
	}
	return e
}
func (m *history) sample(d time.Duration) {
	m.Lock()
	defer m.Unlock()
	if m.samples == 0 {
		m.latency = d
	} else {
		m.latency = (7*m.latency + d) / 8
	}
	m.recent[m.samples%len(m.recent)] = d
	m.samples++
}

// Ignore one isolated high latency sample but slow down on two recent spikes.
func (m *history) fastBase() time.Duration {
	m.Lock()
	defer m.Unlock()
	if m.samples < len(m.recent) {
		return 250 * time.Millisecond
	}
	window := m.recent
	slices.Sort(window[:])
	return window[len(window)-2]
}

func (m *history) timing() (time.Duration, time.Duration) {
	m.Lock()
	defer m.Unlock()
	if m.samples < 4 {
		return 2500 * time.Millisecond, 250 * time.Millisecond
	}
	return min(3200*time.Millisecond, max(1500*time.Millisecond, 6*m.latency)), m.latency
}
func (m *history) gap(h string, f gate.Failure) time.Duration {
	_, base := m.timing()
	delay := min(time.Second, max(300*time.Millisecond, 2*base))
	if m.get(h).Score >= 60 {
		delay /= 2
	}
	if f == gate.ConnectTimeout || f == gate.TLSStall || f == gate.MixedTransport {
		delay += time.Second
	}
	return max(250*time.Millisecond, delay)
}
func (m *history) result(h string, f gate.Failure, backup bool, d time.Duration) {
	m.update(h, func(e *evidence, n *counts) {
		n.Checks++
		e.DecisionMS = d.Milliseconds()
		switch f {
		case gate.EarlyReset:
			e.Reason = "reset"
			n.Resets++
		case gate.MatchingCutoff:
			e.Reason = "body_cutoff"
		case gate.MixedTransport:
			e.Reason = "mixed_transport"
		case gate.TLSStall:
			e.Reason = "tls_stall"
			n.TLSStalls++
		case gate.ConnectTimeout:
			e.Reason = "timeout"
			n.Timeouts++
		default:
			e.Reason = "unconfirmed"
		}
		if backup {
			e.Score = min(100, e.Score+35)
		}
	})
}
func (m *history) load(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 256*1024 {
		return os.ErrPermission
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var entries map[string]evidence
	if json.Unmarshal(b, &entries) != nil || len(entries) > 512 {
		return os.ErrInvalid
	}
	for k, e := range entries {
		if len(k) != 64 || e.Score < 0 || e.Score > 100 {
			return os.ErrInvalid
		}
	}
	m.entries = entries
	m.prune(time.Now())
	return nil
}
func (m *history) save(path string) (err error) {
	m.Lock()
	m.prune(time.Now())
	if path == "" || !m.dirty {
		m.Unlock()
		return nil
	}
	data, err := json.Marshal(m.entries)
	m.dirty = false
	m.Unlock()
	defer func() { m.Lock(); m.persistError = err != nil; m.dirty = m.dirty || err != nil; m.Unlock() }()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".lotsman-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Count encrypted inbound bytes without retaining payload or replaying writes.
type observed struct {
	ready func() bool
	net.Conn
	received int64
	idle     time.Duration
	note     func(int64, error)
	once     sync.Once
}

func (o *observed) Read(p []byte) (int, error) {
	var timer *time.Timer
	var done chan struct{}
	if o.idle > 0 && (o.received == 0 || o.received >= 12000 && o.received <= 65536) {
		size := o.received
		if o.ready != nil && size >= 12000 {
			done = make(chan struct{})
		}
		timer = time.AfterFunc(o.idle, func() {
			o.once.Do(func() {
				o.note(size, syscall.ETIMEDOUT)
				if done == nil {
					return
				}
				tick := time.NewTicker(250 * time.Millisecond)
				defer tick.Stop()
				for range 64 {
					select {
					case <-done:
						return
					case <-tick.C:
					}
					if o.ready() {
						select {
						case <-done:
							return
						default:
							o.Conn.Close()
							return
						}
					}
				}
			})
		})
	}
	n, err := o.Conn.Read(p)
	if done != nil {
		close(done)
	}
	if timer != nil {
		timer.Stop()
	}
	o.received += int64(n)
	if err != nil {
		o.once.Do(func() { o.note(o.received, err) })
	}
	return n, err
}
func (o *observed) CloseWrite() error {
	if c, ok := o.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return o.Conn.Close()
}
