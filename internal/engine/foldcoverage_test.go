package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// routeSite is a value-routed site: the home page links to /idx?page=<handler name> with twenty
// different values (the values are letter strings, neither numeric paging nor a verb, so they are
// route parameters of the "look at a page" kind).
func routeSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/" {
			for i := 0; i < 20; i++ {
				fmt.Fprintf(&b, `<a href="/idx?page=route%c%c">r</a>`, 'k'+i/5, 'k'+i%5)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawlRoutes(t *testing.T) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	srv := routeSite(t)
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return cfg, cw, cli
}

// The values beyond the quota in a value-routed URL are a deliberate fold, not a truncation: it
// has to be accounted for honestly (in the record and in the log), but it must not count as
// "truncated by a cap", or the user will go off to raise a cap that is not binding at all.
func TestRouteFoldIsReportedButIsNotATruncation(t *testing.T) {
	cfg, cw, cli := crawlRoutes(t)
	if cw.RouteCollapsed() == 0 {
		t.Fatalf("twenty values exceed the per-path quota, there should be folds, got 0 (test precondition not met)")
	}
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov != nil {
		t.Errorf("a fold is not a truncation, no coverage record should be written when no other cap was reached (the command line JSON must stay as it was): %+v", cov)
	}

	sink := &memSink{}
	reportFolds(cw, sink)
	got := sink.joined()
	if !strings.Contains(got, "value-routed") || !strings.Contains(got, "still tested") {
		t.Errorf("the log must account for how many were folded and that the parameters are still tested: %s", got)
	}
	// It must not appear in the "truncated by a cap" section either.
	sink2 := &memSink{}
	reportCaps(cfg, cw, 0, sink2)
	if strings.Contains(sink2.joined(), "value-routed") {
		t.Errorf("a fold must not get mixed into the truncation summary: %s", sink2.joined())
	}
}

// When nothing was folded, not a word is said.
func TestNoFoldNoticeWhenNothingFolded(t *testing.T) {
	srv := farm(t, 3)
	_, cw, _ := crawled(t, srv, 500, 0)
	sink := &memSink{}
	reportFolds(cw, sink)
	if sink.count() != 0 {
		t.Errorf("nothing was folded yet something was said: %q", sink.joined())
	}
}
