package scanner

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// A 302 to a landing page with an upper-case host (common in IIS / NetBIOS enterprise environments:
// http://INTRANET01/...), while the links inside the page all use the lower-case host.
//
// The landing page is folded to lower case only once, at the crawl entry (the landing in fetchPage),
// and the page list and the keys of the script clues (jsParams and the like) use that same spelling;
// if they do not agree, BuildDOMTargets splits the landing page into two targets -- one more browser
// visit in the DOM stage (BASE has 6 targets, 7 before the fix).
func TestUpperCaseRedirectLandingIsOneDOMTarget(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://LOCALHOST:%s/page?x=1", port), 302)
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a><a href="/other?q=1">o</a><a href="/home">h</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var p=new URLSearchParams(location.search); var a=p.get("minedname");`)
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/page?x=1">self</a></body></html>`)
		}
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	cfg := config.Default()
	cfg.Targets = []string{"http://localhost:" + port + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := crawler.New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Pages() {
		if strings.Contains(p, "LOCALHOST") {
			t.Errorf("the page list should not keep the upper-case host spelling: %s", p)
		}
	}
	targets := BuildDOMTargets(c.Pages(), c.Points(), c.ScriptParams(), nil)
	landing := 0
	for _, tg := range targets {
		t.Logf("DOM target %s params=%v", tg.URL, tg.Params)
		if strings.Contains(tg.URL, "LOCALHOST") {
			t.Errorf("there should be no upper-case host in a DOM target: %s", tg.URL)
		}
		if strings.HasSuffix(tg.URL, "/page?x=1") {
			landing++
		}
	}
	if landing != 1 {
		t.Errorf("the landing page should have only one DOM target, got %d", landing)
	}
	if len(targets) != 6 {
		t.Errorf("the DOM target count should be 6 (identical to BASE), got %d", len(targets))
	}
	// The script clue keys are the lower-case spelling too: the parameter minedname mined from the
	// landing page must land on that one target
	found := false
	for _, tg := range targets {
		if strings.HasSuffix(tg.URL, "/page?x=1") {
			for _, p := range tg.Params {
				if p == "minedname" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("the script clue minedname should hang on the landing page's target")
	}
}
