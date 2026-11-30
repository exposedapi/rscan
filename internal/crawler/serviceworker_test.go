package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Every way of writing the registration call must be recognised.
func TestFindsServiceWorkerRegistration(t *testing.T) {
	for _, c := range []struct{ js, want string }{
		{`navigator.serviceWorker.register('/sw.js')`, "/sw.js"},
		{`navigator.serviceWorker.register("/service-worker.js")`, "/service-worker.js"},
		{`navigator . serviceWorker . register ( "/pwa/sw.js" )`, "/pwa/sw.js"},
		{`window.navigator.serviceWorker.register('/sw.js', {scope: '/'})`, "/sw.js"},
		{`n.serviceWorker.register("/_next/static/sw.js")`, "/_next/static/sw.js"},
	} {
		got := MineServiceWorkers(c.js)
		if !hasStr(got, c.want) {
			t.Errorf("did not recognise %s, got %v\n  input: %s", c.want, got, c.js)
		}
	}
}

// Anything that is not a registration call must not be recognised.
func TestNonRegistrationIsIgnored(t *testing.T) {
	for _, js := range []string{
		`navigator.serviceWorker.ready.then(f)`,
		`if (!navigator.serviceWorker) return;`,
		`serviceWorker.unregister()`,
		`register("/not-a-sw.js")`,
	} {
		if got := MineServiceWorkers(js); len(got) != 0 {
			t.Errorf("should not be recognised: %s -> %v", js, got)
		}
	}
}

// end-to-end: the routes in the precache manifest must really be crawled.
//
// This path used to be sealed off by three gates together -- sw.js is not in a <script src>, the
// .js suffix gets it filtered out as a static asset, and the registration call is written in an
// inline script while inline scripts do not take the deep-mining path.
// Each of the three gates is reasonable on its own; stacked together they are a whole field
// nobody can see.
func TestServiceWorkerPrecacheIsCrawled(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script>
			if ('serviceWorker' in navigator) {
				navigator.serviceWorker.register('/sw.js');
			}
		</script></body></html>`)
	})
	// this is exactly what a bundler-generated precache manifest looks like
	mux.HandleFunc("/sw.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `self.__precacheManifest = [
			{"url":"/app/dashboard","revision":"a1"},
			{"url":"/app/settings?tab=profile","revision":"b2"},
			{"url":"/app/report/export","revision":"c3"}
		];`)
	})
	for _, p := range []string{"/app/dashboard", "/app/settings", "/app/report/export"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>arrived</body></html>")
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	seen := strings.Join(c.Pages(), "\n")
	for _, p := range []string{"/app/dashboard", "/app/settings", "/app/report/export"} {
		if !strings.Contains(seen, p) {
			t.Errorf("%s from the precache manifest was not crawled", p)
		}
	}
	got := map[string]bool{}
	for _, p := range c.Points() {
		got[p.Name] = true
	}
	if !got["tab"] {
		t.Errorf("the parameter carried in the precache manifest was not registered, got %v", keysOfMap(got))
	}
}

// The budget must have a cap, and it must not be shared with deep-mining -- if it were shared,
// the chunks would eat all the slots.
func TestServiceWorkerBudgetIsSeparate(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.net/"}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	// first burn the deep-mining slots away: take the global cap in full, spread over a number of
	// hosts by the per-host share, then ask for 5 more.
	total := deepBudgetFor(cfg.MaxRequests)
	for i := 0; i < total+5; i++ {
		c.takeDeep(fmt.Sprintf("https://h%d.example.net/chunk%d.js", i/deepHostShare, i))
	}
	if c.takeDeep("https://a.example.net/one-more.js") {
		t.Fatal("test precondition not met: the deep-mining slots should already be used up")
	}
	if !c.takeSW("https://a.example.net/sw.js") {
		t.Error("once the deep-mining slots are used up the service worker cannot get a slot either -- the two budgets are crossed")
	}
	// the same URL is let through only once
	if c.takeSW("https://a.example.net/sw.js") {
		t.Error("the same URL was let through twice")
	}
	for i := 0; i < maxServiceWorkers+3; i++ {
		c.takeSW(fmt.Sprintf("https://a.example.net/sw%d.js", i))
	}
	if c.takeSW("https://a.example.net/sw-last.js") {
		t.Error("still letting through past the cap")
	}
}
