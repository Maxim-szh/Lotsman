package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.org/lotsman/internal/netpath"
)

// Only exact administrator-selected names are stored here. Confirmed names
// are retained with their existing scoped evidence, never with request URLs.
func (c *controller) loadServices(path string) error {
	if err := privateDir(filepath.Dir(path)); err != nil {
		return err
	}
	c.serviceFile = path
	c.manual = map[string]bool{}
	if err := privateProfile(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &c.manual) != nil || c.manual == nil || len(c.manual) > 128 {
		return os.ErrInvalid
	}
	for h, v := range c.manual {
		if !v || !netpath.PublicName(h) || h != strings.ToLower(h) {
			return os.ErrInvalid
		}
	}
	return nil
}

func (c *controller) services(q request) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.serviceFile == "" {
		return map[string]bool{"disabled": true}
	}
	if q.Method != "services" {
		h := strings.ToLower(strings.TrimSpace(q.Host))
		if !netpath.PublicName(h) || (q.Method == "reserve" && (c.excluded(h) || (!c.manual[h] && len(c.manual) >= 128))) {
			return map[string]bool{"invalid": true}
		}
		old := c.manual[h]
		if q.Method == "reserve" {
			c.manual[h] = true
		} else {
			delete(c.manual, h)
		}
		if err := writePolicy(c.serviceFile, c.manual); err != nil {
			if old {
				c.manual[h] = true
			} else {
				delete(c.manual, h)
			}
			return map[string]bool{"write_error": true}
		}
		if !c.manual[h] {
			c.parentOverrides.Delete(h)
		}
		c.invalidateLocked(h)
		c.flushSoon()
	}
	rows := map[string]int64{}
	c.stats.Lock()
	for id, e := range c.stats.entries {
		if e.Service != "" && e.Confirmed != "" && e.Expires > time.Now().Unix() && id == keyOf(e.Service) && netpath.PublicName(e.Service) {
			rows[e.Service] = e.Expires
		}
	}
	c.stats.Unlock()
	for h := range c.manual {
		rows[h] = 0
	}
	return map[string]any{"services": rows}
}
