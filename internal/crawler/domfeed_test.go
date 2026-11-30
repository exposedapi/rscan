package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// domFeedSite brings up a small site with a script: every page references /app.js (which reads
// getParameterByName('feed_name')), and the pages are strung together with links. The script is
// downloaded only once (the crawler caches the mining result by script URL).
func domFeedSite(t *testing.T, pages int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var x = getParameterByName('feed_name'); document.title = x;`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script>`)
		for i := 0; i < pages; i++ {
			fmt.Fprintf(w, `<a href="/p%d?q=1">p%d</a>`, i, i)
		}
		fmt.Fprint(w, `</body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func runDomFeedCrawler(t *testing.T, srv *httptest.Server, feed bool) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 2
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	if feed {
		c.EnableDOMFeed()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// Off by default: not a single entry in the log, and the crawl result is unaffected too.
func TestDOMFeedOffByDefault(t *testing.T) {
	srv := domFeedSite(t, 5)
	c := runDomFeedCrawler(t, srv, false)
	pts, pages, np, ng := c.DOMFeedSince(0, 0)
	if len(pages) != 0 || ng != 0 {
		t.Fatalf("no done page should be registered while it is off, got %d", len(pages))
	}
	if len(pts) != len(c.Points()) || np != len(c.Points()) {
		t.Fatalf("the injection point cursor should read to the end: got %d/%d want %d", len(pts), np, len(c.Points()))
	}
}

// Once it is on, every fetched HTML page is registered exactly once, Mined is the very one in
// jsParams, and Seq increases and is non-zero.
func TestDOMFeedRegistersEveryHTMLPageOnce(t *testing.T) {
	srv := domFeedSite(t, 6)
	c := runDomFeedCrawler(t, srv, true)

	_, pages, _, ng := c.DOMFeedSince(0, 0)
	if ng != len(pages) || len(pages) == 0 {
		t.Fatalf("the cursor should equal the entry count: ng=%d len=%d", ng, len(pages))
	}
	seen := map[string]int{}
	seqs := map[uint64]bool{}
	js := c.ScriptParams()
	for _, p := range pages {
		seen[p.URL]++
		if want := js[p.URL]; len(want) > 0 {
			if !reflect.DeepEqual(p.Mined, want) {
				t.Errorf("Mined for %s does not match jsParams: %v vs %v", p.URL, p.Mined, want)
			}
			if p.Seq == 0 || seqs[p.Seq] {
				t.Errorf("Seq for %s should be non-zero and unique, got %d", p.URL, p.Seq)
			}
			seqs[p.Seq] = true
		} else if p.Seq != 0 {
			t.Errorf("%s did not write jsParams, Seq should be 0, got %d", p.URL, p.Seq)
		}
	}
	for u, n := range seen {
		if n != 1 {
			t.Errorf("%s was registered %d times", u, n)
		}
	}
	// every fetched page is registered (everything on the test site is HTML)
	pgs := c.Pages()
	sort.Strings(pgs)
	var got []string
	for u := range seen {
		got = append(got, u)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(pgs, got) {
		t.Errorf("the done pages should match the fetched pages:\n pages=%v\n feed =%v", pgs, got)
	}
	if len(seqs) == 0 {
		t.Fatalf("the test site's script should mine parameter names, but no page carries a Seq")
	}
}

// Cursors: only the newly added part is copied; an out-of-range cursor is treated as "read to the
// end", with no panic and no replay.
func TestDOMFeedCursorsAndClamp(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	for i := 0; i < 5; i++ {
		c.noteDonePage(fmt.Sprintf("http://example.test/%d", i), nil, nil, uint64(i))
	}
	c.mu.Lock()
	c.points = append(c.points, &model.InjectionPoint{Name: "a"}, &model.InjectionPoint{Name: "b"})
	c.mu.Unlock()

	pts, pages, np, ng := c.DOMFeedSince(0, 0)
	if len(pts) != 2 || len(pages) != 5 || np != 2 || ng != 5 {
		t.Fatalf("first read: %d %d %d %d", len(pts), len(pages), np, ng)
	}
	pts, pages, np, ng = c.DOMFeedSince(np, ng)
	if len(pts) != 0 || len(pages) != 0 || np != 2 || ng != 5 {
		t.Fatalf("it should be empty when nothing was added: %d %d %d %d", len(pts), len(pages), np, ng)
	}
	c.noteDonePage("http://example.test/new", nil, nil, 9)
	_, pages, _, ng = c.DOMFeedSince(2, 5)
	if len(pages) != 1 || pages[0].URL != "http://example.test/new" || ng != 6 {
		t.Fatalf("only the newly added entry should be read: %+v ng=%d", pages, ng)
	}
	for _, cur := range [][2]int{{-1, -1}, {99, 99}} {
		pts, pages, np, ng = c.DOMFeedSince(cur[0], cur[1])
		if len(pts) != 0 || len(pages) != 0 || np != 2 || ng != 6 {
			t.Fatalf("an out-of-range cursor %v should be treated as read to the end: %d %d %d %d", cur, len(pts), len(pages), np, ng)
		}
	}
}

// Registration does not block: several crawl goroutines register concurrently while somebody reads
// over and over, and all of them should finish quickly (inside the lock there is only an append /
// a copy of what was added).
// Elapsed time is not compared here, this only proves that under concurrency there is no deadlock,
// no lost entry and no duplicate.
func TestDOMFeedConcurrentNoteAndRead(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()

	const writers, per = 8, 2000
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				c.noteDonePage(fmt.Sprintf("http://example.test/%d/%d", w, i), nil, nil, 0)
			}
		}(w)
	}
	stop := make(chan struct{})
	total := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		cur := 0
		for {
			_, pages, _, next := c.DOMFeedSince(0, cur)
			total += len(pages)
			cur = next
			select {
			case <-stop:
				_, pages, _, _ = c.DOMFeedSince(0, cur)
				total += len(pages)
				return
			default:
			}
		}
	}()
	wg.Wait()
	close(stop)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the reader did not exit")
	}
	if total != writers*per {
		t.Fatalf("read %d entries, should be %d", total, writers*per)
	}
}

func TestDOMFeedLogIsCapped(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://example.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	c.mu.Lock()
	c.dom.log = make([]DonePage, maxDoneLog)
	c.mu.Unlock()
	c.noteDonePage("http://example.test/over", nil, nil, 0)
	if _, _, _, ng := c.DOMFeedSince(0, 0); ng != maxDoneLog {
		t.Fatalf("nothing more should be registered beyond the cap: %d", ng)
	}
}

func TestKnownParamNames(t *testing.T) {
	names := KnownParamNames()
	if len(names) < 60 || !sort.StringsAreSorted(names) {
		t.Fatalf("it should be a sorted static list (about 68 entries): %d", len(names))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("duplicate: %s", n)
		}
		seen[n] = true
	}
	for _, want := range []string{"q", "redirect", "lang", "returnurl"} {
		if !seen[want] {
			t.Errorf("missing %s", want)
		}
	}
}
