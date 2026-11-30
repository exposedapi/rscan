package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// memSink collects the engine's output in memory.
type memSink struct {
	mu   sync.Mutex
	logs []string
}

func (m *memSink) Log(format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logs = append(m.logs, fmt.Sprintf(format, args...))
}
func (m *memSink) Verbose(string, ...any)                 {}
func (m *memSink) CrawlProgress(int, int, string, string) {}
func (m *memSink) ScanProgress(scanner.Event)             {}
func (m *memSink) Finding(*model.Finding, int)            {}
func (m *memSink) joined() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.logs, "\n")
}
func (m *memSink) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.logs)
}

// notifySink implements the optional CapNotifier on top of memSink.
// A Sink that does not care about cap notifications (the command line, other tests) is a bare
// memSink and must keep working as usual.
type notifySink struct {
	memSink
	capMu sync.Mutex
	caps  []string
}

func (n *notifySink) CapHit(kind string) {
	n.capMu.Lock()
	defer n.capMu.Unlock()
	n.caps = append(n.caps, kind)
}
func (n *notifySink) capsCopy() []string {
	n.capMu.Lock()
	defer n.capMu.Unlock()
	return append([]string(nil), n.caps...)
}

func farm(t *testing.T, n int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, `<a href="/s%c/index">p</a>`, 'a'+i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawled(t *testing.T, srv *httptest.Server, maxPages, maxRequests int) (*config.Config, *crawler.Crawler, *httpx.Client) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxPages = maxPages
	if maxRequests > 0 {
		cfg.MaxRequests = maxRequests
	}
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

func fastWatch(t *testing.T) {
	t.Helper()
	old := watchInterval
	watchInterval = 20 * time.Millisecond
	t.Cleanup(func() { watchInterval = old })
}

// Once the page cap is reached the coverage record must note how many pages were lost; when no cap
// was reached it returns nil (the command line JSON report stays as it was).
func TestCollectCoverage(t *testing.T) {
	capped := farm(t, 26)
	cfg, cw, cli := crawled(t, capped, 5, 0)
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.PagesCapped == 0 {
		t.Fatalf("the page cap was reached, yet the coverage record did not note it: %+v", cov)
	}
	if cov.BudgetExhausted {
		t.Error("the budget is nowhere near used up, it should not be marked exhausted")
	}

	roomy := farm(t, 4)
	cfg2, cw2, cli2 := crawled(t, roomy, 500, 0)
	if cov2 := collectCoverage(cfg2, cw2, cli2, 0, nil); cov2 != nil {
		t.Errorf("should return nil when nothing was truncated, so the JSON report grows no coverage field: %+v", cov2)
	}
}

// An exhausted budget must be visible from the record.
func TestCollectCoverageBudgetExhausted(t *testing.T) {
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)
	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if !cov.BudgetExhausted {
		t.Errorf("a budget of 6 requests was used up long ago, yet the record did not mark it: sent=%d %+v", cli.Sent(), cov)
	}
}

// The number of hosts beyond the host-count cap after the wildcard expansion goes into the record
// unchanged.
func TestCollectCoverageHostsDropped(t *testing.T) {
	srv := farm(t, 3)
	cfg, cw, cli := crawled(t, srv, 500, 0)
	if cov := collectCoverage(cfg, cw, cli, 12, nil); cov.HostsDropped != 12 || !cov.Any() {
		t.Errorf("the number of hosts that went entirely unscanned did not reach the record: %+v", cov)
	}
}

// When a cap is reached while the scan is running, it must say a word at once and notify, and each
// kind must be said only once.
func TestWatchCapsSpeaksOnceAndNotifies(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	sink := &notifySink{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		watchCaps(ctx, done, nil, cfg, cw, cli, sink)
		close(finished)
	}()

	deadline := time.After(3 * time.Second)
	for len(sink.capsCopy()) == 0 {
		select {
		case <-deadline:
			t.Fatal("the page cap was reached long ago, no notification within 3 seconds")
		case <-time.After(10 * time.Millisecond):
		}
	}
	time.Sleep(150 * time.Millisecond) // a few more rounds, to confirm there is no repeat
	if got := sink.capsCopy(); len(got) != 1 || got[0] != CapPages {
		t.Errorf("should notify about the page cap only once, got %v", got)
	}
	if n := strings.Count(sink.joined(), "the page cap was reached"); n != 1 {
		t.Errorf("the same hint should be said only once, got %d times:\n%s", n, sink.joined())
	}
	if !strings.Contains(sink.joined(), "Max pages") {
		t.Errorf("the hint must name the option to adjust:\n%s", sink.joined())
	}

	close(done)
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("the watching goroutine did not exit after the scan ended, it will leak")
	}
}

// A Sink that does not care about cap notifications keeps working as usual: the hint is still in
// the log, there is only no structured notification.
func TestWatchCapsWorksWithPlainSink(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	sink := &memSink{}
	var asSink Sink = sink
	if _, ok := asSink.(CapNotifier); ok {
		t.Fatal("test precondition not met: memSink should not implement CapNotifier")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)

	if got := sink.joined(); !strings.Contains(got, "the page cap was reached") {
		t.Errorf("the hint must be in the log even without a CapNotifier:\n%s", got)
	}
}

// When no cap at all was reached the watching goroutine should not say a single word.
func TestWatchCapsSilentWhenNothingCapped(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 4)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(150 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)
	if sink.count() != 0 || len(sink.capsCopy()) != 0 {
		t.Errorf("nothing was capped, yet it spoke: logs=%q caps=%v", sink.joined(), sink.capsCopy())
	}
}

// An exhausted budget must be said, and it must make the point that "no reflection" does not mean
// there is no reflection -- this is the place the user misreads most easily.
func TestWatchCapsBudgetWarning(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)

	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, nil, cfg, cw, cli, sink)

	found := false
	for _, k := range sink.capsCopy() {
		if k == CapBudget {
			found = true
		}
	}
	if !found {
		t.Fatalf("the budget was used up, yet there was no notification: %v", sink.capsCopy())
	}
	if !strings.Contains(sink.joined(), "no reflection") {
		t.Errorf("the exhausted-budget hint must make clear that the \"no reflection\" in the progress log is not trustworthy:\n%s", sink.joined())
	}
}

// After the crawl has ended the page cap should no longer be announced: the closing summary has
// already said it, and the sentence "newly discovered URLs will no longer be fetched" is wrong
// once the crawl has ended. An exhausted budget, on the other hand, must keep being watched.
func TestWatchCapsStopsAnnouncingPagesAfterCrawl(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 5, 0)

	crawlDone := make(chan struct{})
	close(crawlDone) // the crawl ended long ago
	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, crawlDone, cfg, cw, cli, sink)

	if sink.count() != 0 || len(sink.capsCopy()) != 0 {
		t.Errorf("the crawl has ended, the page cap should no longer be announced: logs=%q caps=%v", sink.joined(), sink.capsCopy())
	}
}

func TestWatchCapsStillWatchesBudgetAfterCrawl(t *testing.T) {
	fastWatch(t)
	srv := farm(t, 26)
	cfg, cw, cli := crawled(t, srv, 500, 6)

	crawlDone := make(chan struct{})
	close(crawlDone)
	sink := &notifySink{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { time.Sleep(200 * time.Millisecond); close(done) }()
	watchCaps(ctx, done, crawlDone, cfg, cw, cli, sink)

	if got := sink.capsCopy(); len(got) != 1 || got[0] != CapBudget {
		t.Errorf("an exhausted budget must still be notified after the crawl ends, got %v", got)
	}
}

func TestHostCapNamesWording(t *testing.T) {
	mk := func(n int) []crawler.HostCap {
		var hs []crawler.HostCap
		for i := 0; i < n; i++ {
			hs = append(hs, crawler.HostCap{Host: fmt.Sprintf("h%d.example.com", i), Dropped: 10 - i})
		}
		return hs
	}
	if got := hostCapNames(mk(2)); got != "h0.example.com, h1.example.com" {
		t.Errorf("two hosts should carry no \"and ... in total\": %q", got)
	}
	got := hostCapNames(mk(5))
	if !strings.HasPrefix(got, "h0.example.com, h1.example.com, h2.example.com and 5 hosts in total") ||
		strings.Contains(got, ", and") {
		t.Errorf("the wording is wrong with more than three hosts: %q", got)
	}
}
