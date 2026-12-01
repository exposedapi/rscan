package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

// crawlTestapp crawls the bundled practice target once and hands back the crawler, so that the
// tests below can look at the injection points it ended up with.
func crawlTestapp(t *testing.T, tune func(*config.Config)) *Crawler {
	t.Helper()
	srv := httptest.NewServer(testapp.New())
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	tune(cfg)
	if err := cfg.Compile(); err != nil {
		t.Fatalf("compile: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl: %v", err)
	}
	return c
}

// A read-only scan must not turn the POST comment form into injection points: probing it would
// store a comment on the target. The GET points have to survive, and the ledger has to count what
// was passed over, otherwise the endpoint just disappears from the results unexplained.
func TestReadOnlyDropsWritePoints(t *testing.T) {
	c := crawlTestapp(t, func(cfg *config.Config) { cfg.ReadOnly = true })

	gets := 0
	for _, p := range c.Points() {
		if m := p.Base.Method; m != "" && m != http.MethodGet && m != http.MethodHead {
			t.Errorf("a read-only scan kept a %s injection point: %s %s", m, p.Base.URL, p.Name)
		}
		if p.Location == model.LocQuery {
			gets++
		}
	}
	if gets == 0 {
		t.Fatal("read-only must not remove the GET query points")
	}
	d := c.Diagnostics(nil)
	if d == nil || d.Crawl == nil || d.Crawl.ReadOnlySkipped == 0 {
		t.Fatalf("the POST form that was skipped must be counted, so the report can say so: %+v", d)
	}
}

// The default stays as it was: without ReadOnly the write points are still generated, so library
// callers and the existing tests are unaffected.
func TestWritePointsKeptWhenNotReadOnly(t *testing.T) {
	c := crawlTestapp(t, func(cfg *config.Config) { cfg.ReadOnly = false })

	writes := 0
	for _, p := range c.Points() {
		if m := p.Base.Method; m != "" && m != http.MethodGet && m != http.MethodHead {
			writes++
		}
	}
	if writes == 0 {
		t.Fatal("without ReadOnly the write requests must still become injection points")
	}
	if d := c.Diagnostics(nil); d != nil && d.Crawl != nil && d.Crawl.ReadOnlySkipped != 0 {
		t.Errorf("nothing was skipped, the ledger must not claim otherwise: %d", d.Crawl.ReadOnlySkipped)
	}
}

// A header the user pinned (a program-mandated User-Agent, or a custom header) must never be an
// injection point: the probe replaces its value, so that one request would go out without it.
func TestPinnedHeadersAreNotInjectionPoints(t *testing.T) {
	c := crawlTestapp(t, func(cfg *config.Config) {
		cfg.TestHeaders = true
		cfg.UserAgent = "bugbounty-researcher"
		cfg.Headers = map[string]string{"x-forwarded-for": "203.0.113.7"}
	})

	seen := map[string]bool{}
	for _, p := range c.Points() {
		if p.Location == model.LocHeader {
			seen[p.Name] = true
		}
	}
	if seen["User-Agent"] || seen["X-Forwarded-For"] {
		t.Errorf("pinned headers were used as injection points: %v", seen)
	}
	if !seen["Referer"] {
		t.Errorf("a header that was not pinned must still be tested: %v", seen)
	}
}

// Without a User-Agent of its own the built-in default is not pinned, or no scan would ever probe
// that header again.
func TestDefaultUserAgentIsNotPinned(t *testing.T) {
	cfg := config.Default()
	if cfg.PinnedHeader("User-Agent") {
		t.Fatal("the built-in User-Agent must stay testable")
	}
	cfg.UserAgent = "custom"
	if !cfg.PinnedHeader("user-agent") {
		t.Fatal("a User-Agent the user set must be pinned, case-insensitively")
	}
}
