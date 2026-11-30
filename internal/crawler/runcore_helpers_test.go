package crawler

import (
	"context"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// This file is the test fixture for the run.go / nonhtml.go / crawlgate.go group of changes:
// it brings up real local sites and runs a real crawl rather than poking at internal
// functions -- the value of these changes all lies in "which pages were actually fetched", and
// unit-testing internal functions cannot prove that.

// rcHits records every request the test site receives (path + query string).
type rcHits struct {
	mu   sync.Mutex
	list []string
}

func (h *rcHits) add(s string) {
	h.mu.Lock()
	h.list = append(h.list, s)
	h.mu.Unlock()
}

func (h *rcHits) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.list...)
}

// pathsWithPrefix returns the requests whose path (without the query string) starts with prefix,
// keeping the order they were received in.
func (h *rcHits) pathsWithPrefix(prefix string) []string {
	var out []string
	for _, s := range h.all() {
		p := s
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		if strings.HasPrefix(p, prefix) {
			out = append(out, s)
		}
	}
	return out
}

// has reports whether exactly this request (path + query string) was ever received.
func (h *rcHits) has(requestURI string) bool {
	for _, s := range h.all() {
		if s == requestURI {
			return true
		}
	}
	return false
}

// rcCrawl runs one real crawl over targets. tune adjusts the config and the crawler before the
// config is compiled.
func rcCrawl(t *testing.T, targets []string, tune func(cfg *config.Config, c *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	c := New(cfg, nil)
	if tune != nil {
		tune(cfg, c)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// rcBare builds a crawler with a compiled config and no network, for feeding collect directly.
func rcBare(t *testing.T) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"http://a.example.com/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	return New(cfg, nil)
}

// rcPointKeys returns the deduplicated injection point keys (method + URL + location + parameter
// name), sorted.
// origin is the test site's URL and is stripped out of the keys: every site that is brought up
// gets a different port, and without stripping it there is no way to compare across runs.
func rcPointKeys(c *Crawler, origin string) []string {
	seen := map[string]bool{}
	var keys []string
	for _, p := range c.Points() {
		k := p.Base.Method + " " + strings.ReplaceAll(p.Base.URL, origin, "") + " " + string(p.Location) + ":" + p.Name
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func rcSameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// rcAlpha writes an index as a purely alphabetic value name (0 -> "haa", 1 -> "hab" ...), used to
// build "many handler names all different from each other".
//
// Value-routed detection does not take "letter prefix + digits" (v0, p2, page-2) for a handler --
// that is pagination -- and it does not let through words carrying a state-changing verb either,
// so the batch of handler names the test needs must be purely alphabetic and must not happen to
// be a verb word. Three letters starting with h cannot make up a single verb word.
func rcAlpha(i int) string {
	return "h" + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}
