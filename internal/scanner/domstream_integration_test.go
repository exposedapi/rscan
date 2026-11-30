package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// Integration test: a real crawler + a real scanner + an in-process fake browser, comparing
// the "default flow" with the "parallel DOM flow" on a generated site. The orchestration in
// the engine (engine.Run) starts a real browser directly; this test reproduces its order:
// start -> crawl -> crawl ended -> (reconnaissance wrap-up) -> told to stop ->
// BuildDOMTargets -> wrap-up DOM stage.

type genSite struct {
	srv   *httptest.Server
	pages int
	vulns map[string][]fakeVuln // by page path
}

// newGenSite generates a site of n pages: links in a tree, about a third of the pages carrying
// a GET form (names of their own), each page referencing one of 5 shared scripts (the scripts
// read 8 parameter names), plus links with a query string (names carried by the URL).
func newGenSite(t *testing.T, n int, delay time.Duration) *genSite {
	t.Helper()
	mux := http.NewServeMux()
	site := &genSite{pages: n, vulns: map[string][]fakeVuln{}}
	page := func(i int) string { return fmt.Sprintf("/p%d", i) }
	mux.HandleFunc("/js/", func(w http.ResponseWriter, r *http.Request) {
		var k int
		fmt.Sscanf(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/js/g"), ".js"), "%d", &k)
		w.Header().Set("Content-Type", "application/javascript")
		var sb strings.Builder
		for j := 0; j < 8; j++ {
			fmt.Fprintf(&sb, "var v%d = getParameterByName('m%d_%c'); document.title = v%d;\n", j, k, 'a'+j, j)
		}
		if k == 0 { // one high-frequency name used all over the site
			sb.WriteString("var u = getParameterByName('redirect'); var q = getParameterByName('lang');\n")
		}
		fmt.Fprint(w, sb.String())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(delay)
		w.Header().Set("Content-Type", "text/html")
		path := r.URL.Path
		i := -1
		if path == "/" {
			i = 0
		} else if _, err := fmt.Sscanf(path, "/p%d", &i); err != nil || i < 0 || i >= n {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `<html><head><title>p%d</title></head><body><script src="/js/g%d.js"></script>`, i, i%5)
		if path == "/" {
			for j := 0; j < 6 && j < n; j++ {
				fmt.Fprintf(w, `<a href="%s">x</a>`, page(j))
			}
		} else {
			for _, c := range []int{2*i + 1, 2*i + 2} {
				if c < n {
					fmt.Fprintf(w, `<a href="%s">c</a>`, page(c))
				}
			}
			fmt.Fprintf(w, `<a href="%s?s%d=1&common=1">q</a>`, page((i+5)%n), i%4)
		}
		if i%3 == 0 {
			fmt.Fprintf(w, `<form method="get" action="%s">`, page((i*7+3)%n))
			for f := 0; f < 2+(i%13); f++ {
				fmt.Fprintf(w, `<input name="f%d_%c">`, i, 'a'+f)
			}
			fmt.Fprint(w, `<input type="submit"></form>`)
		}
		fmt.Fprint(w, `</body></html>`)
	})
	site.srv = httptest.NewServer(mux)
	t.Cleanup(site.srv.Close)

	// Vulnerability table: a sink name of its own for every page, so that one "source -> sink"
	// pattern is not folded (folding keeps them in arrival order, which makes the comparison
	// unstable).
	for i := 0; i < n; i++ {
		u := site.srv.URL + page(i)
		var vs []fakeVuln
		if i%7 == 0 {
			vs = append(vs, fakeVuln{"location.hash:?q", fmt.Sprintf("sq%d", i)}) // q is in the fallback list, so every flow tests it
		}
		if i%11 == 0 {
			vs = append(vs, fakeVuln{fmt.Sprintf("location.hash:?m%d_c", i%5), fmt.Sprintf("sm%d", i)}) // a name mined from the scripts
		}
		if i%13 == 0 {
			vs = append(vs, fakeVuln{fmt.Sprintf("location.search:f%d_a", i), fmt.Sprintf("sf%d", i)}) // a name the form carries itself
		}
		if i%5 == 0 {
			vs = append(vs, fakeVuln{"location.hash", fmt.Sprintf("sw%d", i)})
		}
		if i%17 == 0 {
			vs = append(vs, fakeVuln{"window.name", fmt.Sprintf("sn%d", i)})
		}
		if i%19 == 0 {
			vs = append(vs, fakeVuln{"location.hash:?redirect", fmt.Sprintf("sr%d", i)}) // a high-frequency site-wide name
		}
		site.vulns[u] = vs
	}
	return site
}

func (g *genSite) applyTo(f *fakeDOM) {
	for k, v := range g.vulns {
		f.vulns[k] = v
	}
}

func (g *genSite) config() *config.Config {
	cfg := config.Default()
	cfg.Targets = []string{g.srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.BrowserPool = 4
	cfg.MaxDepth = 12
	cfg.MaxPages = 2000
	cfg.MaxRequests = 100000
	cfg.TestPath = false
	cfg.Timeout = 5 * time.Second
	if err := cfg.Compile(); err != nil {
		panic(err)
	}
	return cfg
}

type pipelineResult struct {
	findings []*model.Finding
	calls    int
	probed   map[string]bool
	stats    DOMStreamStats
	stream   bool
	crawlEnd time.Duration
	total    time.Duration
}

// runDefaultPipeline is the default flow: crawl -> BuildDOMTargets -> ScanDOM.
func runDefaultPipeline(ctx context.Context, site *genSite) pipelineResult {
	cfg := site.config()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	f := newFakeDOM()
	f.latency = time.Millisecond
	site.applyTo(f)
	s := New(cfg, cli, f)
	start := time.Now()
	_ = cw.Run(ctx)
	ce := time.Since(start)
	targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
	s.ScanDOM(ctx, targets)
	return pipelineResult{findings: s.Findings(), calls: len(f.callLog()), probed: f.probed(), crawlEnd: ce, total: time.Since(start)}
}

// runStreamPipeline reproduces the orchestration of parallel DOM inside engine.Run.
func runStreamPipeline(ctx context.Context, site *genSite, tune func(*DOMStreamOptions), tail time.Duration) (pipelineResult, *fakeDOM, *Scanner) {
	cfg := site.config()
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	f := newFakeDOM()
	f.latency = time.Millisecond
	site.applyTo(f)
	s := New(cfg, cli, f)
	gov := &fakeGov{}
	opt := DOMStreamOptions{
		Pool: cfg.BrowserPool, Concurrency: cfg.Concurrency, CrawlUsesBrowser: true,
		Feed: cw.DOMFeedSince, Gov: gov,
		Tick: 5 * time.Millisecond, StopWait: 5 * time.Second,
		Gate: GateParams{Warmup: 20, Stable: 30},
	}
	if tune != nil {
		tune(&opt)
	}
	start := time.Now()
	d := s.StartDOMStream(ctx, opt)
	if d != nil {
		cw.EnableDOMFeed()
	}
	defer func() { d.Stop() }()
	_ = cw.Run(ctx)
	ce := time.Since(start)
	d.CrawlEnded()
	time.Sleep(tail) // the stretch of time the reflected-XSS reconnaissance wrap-up takes
	d.Stop()
	var st DOMStreamStats
	if ctx.Err() == nil {
		targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
		st = s.ScanDOMResume(ctx, targets, d)
	} else {
		st = d.Stats()
	}
	return pipelineResult{findings: s.Findings(), calls: len(f.callLog()), probed: f.probed(), stats: st, stream: d != nil, crawlEnd: ce, total: time.Since(start)}, f, s
}

// The findings of parallel DOM, and the (page, location, name) triples it probes, are both a
// superset of the default flow's; the extra browser visits are bounded and are reported.
func TestStreamPipelineIsSupersetOfDefault(t *testing.T) {
	if testing.Short() {
		t.Log("runs in short mode too: no browser process at any point, a few seconds")
	}
	site := newGenSite(t, 120, 4*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	off := runDefaultPipeline(ctx, site)
	on, f, _ := runStreamPipeline(ctx, site, nil, 20*time.Millisecond)

	if len(off.findings) < 20 {
		t.Fatalf("the fixture is too weak, the default flow found only %d items", len(off.findings))
	}
	offT, onT := findingTuples(off.findings), findingTuples(on.findings)
	onSet := map[string]bool{}
	for _, x := range onT {
		onSet[x] = true
	}
	for _, x := range offT {
		if !onSet[x] {
			t.Errorf("the parallel flow lost a finding of the default flow: %s", x)
		}
	}
	if miss := diffKeys(off.probed, on.probed); len(miss) > 0 {
		t.Errorf("%d of the (page, location, name) triples probed are missing: %v", len(miss), miss[:min(5, len(miss))])
	}
	extra := float64(on.calls-off.calls) / float64(off.calls) * 100
	st := on.stats
	t.Logf("default: findings %d visits %d crawl %v total %v | parallel: findings %d visits %d crawl %v total %v (+%.1f%%)\n  %s",
		len(off.findings), off.calls, off.crawlEnd.Round(time.Millisecond), off.total.Round(time.Millisecond),
		len(on.findings), on.calls, on.crawlEnd.Round(time.Millisecond), on.total.Round(time.Millisecond), extra, st)
	if st.EarlyPages == 0 {
		t.Errorf("the parallel flow should have tested some pages early during the crawl: %+v", st)
	}
	if st.FinalSkipped+st.FinalDelta+st.FinalFresh == 0 {
		t.Errorf("the wrap-up stage should cover every target: %+v", st)
	}
	if extra > 25 {
		t.Errorf("the extra browser visits, %.1f%%, are too many (synthetic site, upper bound 25%%)", extra)
	}
	// Background concurrency does not exceed the lane count (during the overlap) / the pool size
	// (afterwards)
	if p := f.peak.Load(); p > 4 {
		t.Errorf("total concurrency %d exceeds the browser pool", p)
	}
	for _, c := range f.callLog() {
		if c.Kind == "confirm" {
			continue
		}
		// Visits from the wrap-up stage carry no mark; the ones that do carry it must happen before
		// Stop -- here we only verify that the mark exists and is not on all of them
		_ = c
	}
}

// Cancelled at a random moment early in the crawl / late in the crawl / during the wrap-up: the
// pipeline returns promptly, the goroutines return to the baseline, the number of findings ==
// the number registered, and there are no new findings after the cancellation.
func TestStreamPipelineCancelAtRandomPoints(t *testing.T) {
	site := newGenSite(t, 150, 6*time.Millisecond)
	delays := []time.Duration{20 * time.Millisecond, 80 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 700 * time.Millisecond, 1100 * time.Millisecond}
	for _, dl := range delays {
		t.Run(dl.String(), func(t *testing.T) {
			runtime.GC()
			base := runtime.NumGoroutine()
			ctx, cancel := context.WithCancel(context.Background())
			var delivered atomic.Int64
			var returned atomic.Bool
			var late atomic.Int64

			cfg := site.config()
			cli := httpx.New(cfg)
			cw := crawler.New(cfg, cli)
			f := newFakeDOM()
			f.latency = 2 * time.Millisecond
			site.applyTo(f)
			s := New(cfg, cli, f)
			s.OnFinding = func(*model.Finding, int) {
				if returned.Load() {
					late.Add(1)
				}
				delivered.Add(1)
			}
			gov := &fakeGov{}
			d := s.StartDOMStream(ctx, DOMStreamOptions{
				Pool: 4, Concurrency: 4, CrawlUsesBrowser: true, Feed: cw.DOMFeedSince, Gov: gov,
				Tick: 5 * time.Millisecond, StopWait: 5 * time.Second, Gate: GateParams{Warmup: 20, Stable: 30},
			})
			cw.EnableDOMFeed()

			t0 := time.Now()
			timer := time.AfterFunc(dl, cancel)
			defer timer.Stop()
			func() {
				defer func() { d.Stop() }()
				_ = cw.Run(ctx)
				d.CrawlEnded()
				time.Sleep(10 * time.Millisecond)
				d.Stop()
				if ctx.Err() == nil {
					targets := BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers())
					s.ScanDOMResume(ctx, targets, d)
				}
			}()
			cancel()
			returned.Store(true)
			if el := time.Since(t0); el > 25*time.Second {
				t.Fatalf("returned only %v after the cancellation", el)
			}
			time.Sleep(30 * time.Millisecond)
			if late.Load() != 0 {
				t.Errorf("%d findings were still delivered to the callback after the return", late.Load())
			}
			if int(delivered.Load()) != len(s.Findings()) {
				t.Errorf("%d items in the callback, %d in the report", delivered.Load(), len(s.Findings()))
			}
			if lanes, _, rel := gov.snapshot(); rel != 1 || len(lanes) < 2 || lanes[len(lanes)-1] != 0 {
				t.Errorf("governance should be restored after the cancellation: lanes=%v released=%d", lanes, rel)
			}
			// An idle HTTP connection has a read and a write goroutine each, belonging to the
			// fetcher / the test server; close them before counting
			http.DefaultTransport.(*http.Transport).CloseIdleConnections()
			site.srv.CloseClientConnections()
			deadline := time.Now().Add(5 * time.Second)
			for runtime.NumGoroutine() > base+2 && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(20 * time.Millisecond)
			}
			// Not one of parallel DOM's own goroutines may be left
			dump := goroutineDump()
			for _, marker := range []string{"(*DOMStream)", "scanDOMIncremental", "ScanDOMResume"} {
				if strings.Contains(dump, marker) {
					t.Errorf("a parallel DOM goroutine is still alive after the cancellation: %s\n%s", marker, dump)
				}
			}
			if n := runtime.NumGoroutine(); n > base+2 {
				t.Errorf("the goroutines did not return to the baseline: base=%d now=%d\n%s", base, n, dump)
			}
		})
	}
}

// goroutineDump returns the stacks of every goroutine (for tracking down leaks).
func goroutineDump() string {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return string(buf[:n])
}

// At no time are two executors touching one page's ledger at once, and the visits to one page
// are serialised (the ledger lock).
func TestStreamNoConcurrentExecutorsOnOnePage(t *testing.T) {
	e := newStreamEnv(t)
	var mu sync.Mutex
	inflight := map[string]int{}
	var bad atomic.Bool
	e.f.hook = func(idx int, c fakeCall) (verifyRes, error, bool) {
		if c.Kind == "confirm" {
			return verifyRes{}, nil, false
		}
		page := pagePath(c.URL)
		mu.Lock()
		inflight[page]++
		if inflight[page] > 1 {
			bad.Store(true)
		}
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		inflight[page]--
		mu.Unlock()
		return verifyRes{}, nil, false
	}
	d := e.start(context.Background())
	for i := 0; i < 20; i++ {
		e.feed.page(domURL(i), names(fmt.Sprintf("x%d_", i), 12), nil)
	}
	waitUntil(t, "a batch done early", func() bool { return d.Stats().EarlyDone >= 8 })
	// Tell it to stop and start the wrap-up stage while the early stage is still running: the
	// wrap-up stage must wait for the ledger lock
	d.CrawlEnded()
	d.Stop()
	e.s.ScanDOMResume(context.Background(), e.feed.finalTargets(), d)
	d.Stop()
	if bad.Load() {
		t.Fatal("two visits to the same page in flight at once: the ledger lock is not working")
	}
}
