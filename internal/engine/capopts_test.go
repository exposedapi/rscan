package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// How the adjustable fixed caps (crawler.CapOptions) are wired up inside the engine: the options
// really do reach the crawler, the default output is word for word identical, the text for a cap
// that was reached names the option and gives a suggested value, and the coverage record carries
// the breakdown.

// capRecSite starts a single-page application and records every request: the entry script refers
// to nChunks chunks as literals and declares a source map (the same shape as deepChunkSite, only
// with request recording added).
func capRecSite(t *testing.T, nChunks int) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><script src="/static/app.js"></script></body></html>`)
		case r.URL.Path == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			var b strings.Builder
			for i := 0; i < nChunks; i++ {
				fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
			}
			b.WriteString("\n//# sourceMappingURL=app.js.map")
			fmt.Fprint(w, b.String())
		case strings.HasSuffix(r.URL.Path, ".map"):
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/x/y?z=1';"]}`)
		case strings.HasPrefix(r.URL.Path, "/static/"):
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var r=1;`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := append([]string(nil), hits...)
		sort.Strings(out)
		return out
	}
}

// capCrawl runs one crawl over srv, setting the caps from caps before Run (the same call the engine
// makes).
func capCrawl(t *testing.T, srv *httptest.Server, caps *crawler.CapOptions) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxPages = 500
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if caps != nil {
		cw.SetCaps(*caps)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return cfg, cw, cli
}

func chunkHits(hits []string) (n int) {
	for _, h := range hits {
		if strings.Contains(h, "chunk-") {
			n++
		}
	}
	return
}

// 40 chunks + a source map = 41 deep-mining demands, 30 per host by default: 11 never get their
// turn, and raising it to 60 fetches them all.
// control: default / every default value filled in / not set at all -- the request logs of all
// three match line for line.
func TestDeepPerHostOptionEndToEnd(t *testing.T) {
	logs := map[string][]string{}
	for name, caps := range map[string]*crawler.CapOptions{
		"not set":               nil,
		"all default":           {},
		"default values filled": {DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300},
	} {
		srv, hits := capRecSite(t, 40)
		_, cw, _ := capCrawl(t, srv, caps)
		logs[name] = hits()
		if _, over, _, share := cw.DeepBudget(); over != 11 || share != 30 {
			t.Errorf("%s: by default 11 should never get their turn (share 30): over=%d share=%d", name, over, share)
		}
	}
	// The site URLs differ (the port), so the request paths must match line for line.
	for name, l := range logs {
		if !reflect.DeepEqual(l, logs["not set"]) {
			t.Errorf("the request log of %s differs from not set:\n%v\n%v", name, l, logs["not set"])
		}
	}
	if n := chunkHits(logs["not set"]); n != 30-1 { // one of the 30 slots went to the source map
		t.Errorf("by default 29 chunks + 1 source map should be fetched, got %d chunk requests", n)
	}

	srv, hits := capRecSite(t, 40)
	_, cw, _ := capCrawl(t, srv, &crawler.CapOptions{DeepPerHost: 60})
	if used, over, _, share := cw.DeepBudget(); over != 0 || share != 60 || used != 41 {
		t.Errorf("raised to 60 should fetch them all: used=%d over=%d share=%d", used, over, share)
	}
	if n := chunkHits(hits()); n != 40 {
		t.Errorf("raised to 60 should fetch all 40 chunks, got %d", n)
	}
}

// The text for a cap that was reached names the option and gives a suggested value; after it is
// raised to the suggested value the same site reaches no cap again and the closing summary says
// not a single word.
func TestDeepQuotaTextNamesTheOption(t *testing.T) {
	srv := deepChunkSite(t, 40) // 41 demands, 30 per host by default
	cfg, cw, cli := capCrawl(t, srv, nil)

	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	out := sink.joined()
	for _, want := range []string{"--deep-per-host", "is now 30", ">= 41", "--max-requests", "deep-mining quota"} {
		if !strings.Contains(out, want) {
			t.Errorf("the closing summary is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "each host's share is fixed") {
		t.Errorf("the share can be adjusted now, it should no longer be called fixed:\n%s", out)
	}
	if strings.Contains(out, "--deep-fetches") {
		t.Errorf("the global quota reached no cap, nobody should be sent to adjust it:\n%s", out)
	}

	// The coverage record carries the breakdown, and the suggested value matches the log.
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.CapAdvice == nil || cov.CapAdvice.Deep == nil {
		t.Fatalf("the coverage record is missing the breakdown: %+v", cov)
	}
	d := cov.CapAdvice.Deep
	if d.NeedHost != 41 || d.OverHost != 11 || d.HostShare != 30 {
		t.Errorf("the breakdown is wrong: %+v", d)
	}
	b, _ := json.Marshal(cov)
	if !strings.Contains(string(b), `"cap_advice"`) || !strings.Contains(string(b), `"need_host":41`) {
		t.Errorf("the JSON must carry cap_advice.need_host: %s", b)
	}

	// Adjusted as advised: no cap is reached again, the coverage record is nil, the summary is silent.
	cfg2, cw2, cli2 := capCrawl(t, srv, &crawler.CapOptions{DeepPerHost: d.NeedHost})
	if cov := collectCoverage(cfg2, cw2, cli2, 0, nil); cov != nil {
		t.Errorf("no cap should be reached again after adjusting to the suggested value: %+v", cov)
	}
	sink2 := &memSink{}
	reportCaps(cfg2, cw2, 0, sink2)
	if sink2.count() != 0 {
		t.Errorf("no cap was reached, yet it spoke:\n%s", sink2.joined())
	}
}

// control: for a scan that reached no cap, the coverage record's JSON has no cap_advice (without a
// coverage there can be none).
func TestCapAdviceAbsentWhenNothingBinds(t *testing.T) {
	srv := deepChunkSite(t, 10)
	cfg, cw, cli := capCrawl(t, srv, nil)
	if cw.CapAdvice() != nil {
		t.Error("no cap was reached, there should be no breakdown")
	}
	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil {
		t.Errorf("should return nil when no cap was reached: %+v", cov)
	}
}

// Site entries and the entries of wildcard hosts: the summary names --sitemap-entries /
// --host-entries / --host-entries-total and gives the numbers.
func TestWellKnownTextNamesTheOptions(t *testing.T) {
	target := wkCapsSite(t, 0, 620) // 620 URLs of one template, adoption cap 500
	host := wkCapsSite(t, 22, 0)    // 22 directories, cap 15 per host
	out := wkCapsReport(t, target, host)
	for _, want := range []string{"cap 500", "--sitemap-entries", ">= 620", "--host-entries", ">= 22", "at most 15 per host"} {
		if !strings.Contains(out, want) {
			t.Errorf("the summary is missing %q:\n%s", want, out)
		}
	}
	// The total cap was not reached (22 < 300): nobody should be sent to adjust it.
	if strings.Contains(out, "--host-entries-total") {
		t.Errorf("the total cap was not reached, it should not be mentioned:\n%s", out)
	}
}

// After adjusting as advised, the same site is no longer truncated.
func TestWellKnownSuggestedValuesFixTheTruncation(t *testing.T) {
	target := wkCapsSite(t, 0, 620)
	host := wkCapsSite(t, 22, 0)
	run := func(caps crawler.CapOptions) string {
		cfg := config.Default()
		cfg.Targets = []string{target.URL + "/"}
		cfg.SeedURLs = []string{host.URL + "/"}
		cfg.MaxDepth = 0
		cfg.MaxPages = 3000
		cfg.RateLimit = 0
		cfg.Concurrency = 8
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		cw := crawler.New(cfg, httpx.New(cfg))
		cw.MaxPagesPerHost = 100 // half of the pages per host (50) does not hold 22 down
		cw.SetCaps(caps)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := cw.Run(ctx); err != nil {
			t.Fatal(err)
		}
		sink := &memSink{}
		reportCaps(cfg, cw, 0, sink)
		return sink.joined()
	}
	if out := run(crawler.CapOptions{}); !strings.Contains(out, "robots.txt / sitemap") {
		t.Fatalf("precondition not met: the default should reach a cap:\n%s", out)
	}
	if out := run(crawler.CapOptions{SitemapEntries: 620, HostEntries: 22}); strings.Contains(out, "robots.txt / sitemap") {
		t.Errorf("after adjusting to the suggested values it should no longer say robots/sitemap was truncated:\n%s", out)
	}
}

// Options.Caps really do reach the crawler through engine.Run: run the whole flow once, the default
// does not fetch everything, raised it fetches everything.
// With all defaults / with the default values filled in, the log has no "advanced cap" line (the
// output of a default scan is word for word identical).
func TestEngineRunWiresCaps(t *testing.T) {
	count := func(caps crawler.CapOptions) (chunks int, log string) {
		srv, hits := capRecSite(t, 40)
		_, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{Caps: caps})
		return chunkHits(hits()), sink.joined()
	}
	n, log := count(crawler.CapOptions{})
	if n != 29 || strings.Contains(log, "advanced cap") {
		t.Errorf("the default should fetch 29 chunks and not mention an advanced cap: n=%d\n%s", n, log)
	}
	if n, log := count(crawler.CapOptions{DeepPerHost: 30, SitemapEntries: 500}); n != 29 || strings.Contains(log, "advanced cap") {
		t.Errorf("filling in the default values should behave like the default: n=%d\n%s", n, log)
	}
	n, log = count(crawler.CapOptions{DeepPerHost: 60})
	if n != 40 {
		t.Errorf("DeepPerHost=60 should fetch all 40 chunks, got %d", n)
	}
	if !strings.Contains(log, "advanced cap") || !strings.Contains(log, "--deep-per-host 60") {
		t.Errorf("an adjusted cap must be made clear in the log:\n%s", log)
	}
	if strings.Contains(log, "deep-mining quota") {
		t.Errorf("after raising it the deep-mining quota should no longer be reached:\n%s", log)
	}
}
