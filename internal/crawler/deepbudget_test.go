package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Cases for the deep-mining quota. It used to be a hard-coded 30, shared by the whole scan and by
// every host, and it said nothing when it hit the ceiling.
// Three things are pinned here: every host gets a share, hitting the ceiling is recorded and
// reported, and a single host that does not hit the ceiling behaves word for word as before.

func TestDeepBudgetForFollowsRequestBudget(t *testing.T) {
	for _, c := range []struct{ budget, want int }{
		{1, 30},        // however small the budget, never below the original 30
		{500, 30},      // 0.2% is only 1, so it lands on the lower bound
		{15000, 30},    // 0.2% is exactly 30
		{30000, 60},    // widens with the budget
		{60000, 120},   // the default budget
		{150000, 300},  // exactly at the ceiling
		{5000000, 300}, // larger still is capped, to keep the chunks from being unlimited
		{0, 300},       // 0 means an unlimited budget, use the ceiling value
		{-1, 300},
	} {
		if got := deepBudgetFor(c.budget); got != c.want {
			t.Errorf("deepBudgetFor(%d) = %d, want %d", c.budget, got, c.want)
		}
	}
	if minDeepBudget != 30 {
		t.Errorf("the lower bound must be the original 30, otherwise the behaviour changes on a small budget: %d", minDeepBudget)
	}
	if deepHostShare > minDeepBudget {
		t.Errorf("the per-host share %d should not exceed the global lower bound %d, otherwise the behaviour of a single-host small-budget scan changes", deepHostShare, minDeepBudget)
	}
}

func newDeepUnitCrawler(t *testing.T, maxRequests int) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.net/"}
	if maxRequests != 0 {
		cfg.MaxRequests = maxRequests
	}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	return New(cfg, httpx.New(cfg))
}

// A single host gets at most its own share, and the other hosts are unaffected.
func TestTakeDeepPerHostShare(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	granted := 0
	for i := 0; i < deepHostShare+10; i++ {
		if c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i)) {
			granted++
		}
	}
	if granted != deepHostShare {
		t.Fatalf("a single host should get exactly %d slots, got %d", deepHostShare, granted)
	}
	// another host still gets some -- this is what "one host cannot eat up everyone else's" means
	if !c.takeDeep("https://b.example.net/c0.js") {
		t.Error("after host A used up its share, host B could not get a single slot, the share is not working")
	}
	// a different port is a different site
	if !c.takeDeep("https://a.example.net:8443/c0.js") {
		t.Error("another port on the same hostname should have a share of its own")
	}
	used, over, limit, share := c.DeepBudget()
	if used != deepHostShare+2 || over != 10 || limit != deepBudgetFor(60000) || share != deepHostShare {
		t.Errorf("the usage is wrong: used=%d over=%d limit=%d share=%d", used, over, limit, share)
	}
}

// URLs that never got its turn are deduplicated by URL: when the same chunk is referenced by ten
// entry scripts, what went unread is one chunk, not ten.
// Requesting a URL that has already been fetched does not count as "never got its turn" either.
func TestTakeDeepOverQuotaDedupesByURL(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < deepHostShare; i++ {
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i))
	}
	for i := 0; i < 5; i++ {
		c.takeDeep("https://a.example.net/late.js")
	}
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("the same URL that never got its turn was requested 5 times, only 1 should be counted, got %d", over)
	}
	c.takeDeep("https://a.example.net/c0.js") // fetched long ago
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("re-requesting an already fetched URL should not count as never got its turn, got %d", over)
	}
}

// The global cap is the master gate: when the sum of the per-host shares exceeds it, the later
// hosts get nothing.
func TestTakeDeepGlobalCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0) // the default budget 60000 -> global 120
	total := deepBudgetFor(c.cfg.MaxRequests)
	perHostDemand := deepHostShare
	granted := 0
	for h := 0; h < total/perHostDemand+2; h++ {
		for i := 0; i < perHostDemand; i++ {
			if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
				granted++
			}
		}
	}
	if granted != total {
		t.Errorf("global cap %d, got %d admitted", total, granted)
	}
	used, over, _, _ := c.DeepBudget()
	if used != total || over != 2*perHostDemand {
		t.Errorf("the usage is wrong: used=%d over=%d, want %d and %d", used, over, total, 2*perHostDemand)
	}
}

// On a small budget the global cap is the original 30: the behaviour is the same as before the change.
func TestTakeDeepSmallBudgetKeepsOldCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 1000)
	granted := 0
	for h := 0; h < 5; h++ {
		for i := 0; i < 20; i++ {
			if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
				granted++
			}
		}
	}
	if granted != 30 {
		t.Errorf("with a budget of 1000 the global cap should still be 30, got %d admitted", granted)
	}
}

// Once the cumulative size reaches the ceiling nothing more is admitted, and it is counted under
// "never got its turn".
func TestTakeDeepByteCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	if !c.takeDeep("https://a.example.net/first.js") {
		t.Fatal("the size has not reached the ceiling, it should be admitted")
	}
	c.noteDeepBytes(maxDeepBytes - 1)
	if !c.takeDeep("https://a.example.net/second.js") {
		t.Error("1 byte short of the ceiling, it should still be admitted")
	}
	c.noteDeepBytes(1)
	if c.takeDeep("https://a.example.net/third.js") {
		t.Error("nothing more should be admitted once the cumulative size reaches the ceiling")
	}
	if _, over, _, _ := c.DeepBudget(); over != 1 {
		t.Errorf("a URL blocked by the size ceiling must be counted as never got its turn, got %d", over)
	}
	// not below the original theoretical maximum of 30 x 8MB, so no scan that could fetch everything before is truncated by it
	if maxDeepBytes < 30*(8<<20) {
		t.Errorf("the size cap %d MB is below the original theoretical maximum of 240 MB, which would make scans that used to fetch everything fetch less", maxDeepBytes>>20)
	}
}

// ---- end-to-end: actually crawl a few single-page applications ----

type deepHits struct {
	mu   sync.Mutex
	hits []string
}

func (h *deepHits) add(s string) {
	h.mu.Lock()
	h.hits = append(h.hits, s)
	h.mu.Unlock()
}

func (h *deepHits) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.hits...)
}

// deepSPA brings up a single-page application: the home page -> the entry script (which declares a
// source map and references nChunks chunks as literals) -> every chunk and the source map. Every
// request is recorded into hits as "site name path".
func deepSPA(t *testing.T, name string, nChunks int, hits *deepHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(name + " " + r.URL.Path)
		p := r.URL.Path
		switch {
		case p == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><div id=app></div><script src="/static/app.js"></script></body></html>`)
		case p == "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			var b strings.Builder
			b.WriteString(`var routes=[{path:'/home'}];`)
			for i := 0; i < nChunks; i++ {
				fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
			}
			b.WriteString("\n//# sourceMappingURL=app.js.map")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(p, "/static/chunk-"):
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `var r={path:'/%s/feature'};`, name)
		case p == "/static/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/only-in-map/route?secretparam=1';"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runDeepCrawl(t *testing.T, targets []string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = targets
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c
}

// deepFetches counts how many times each site was deep-mined (chunks + source map).
func deepFetches(hits *deepHits) map[string]int {
	out := map[string]int{}
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			out[f[0]]++
		}
	}
	return out
}

// Four hosts, each with one source map plus 35 chunks (36 slots demanded).
//
// Originally the 30 slots were shared globally and whoever arrived first took them all: measured
// as {9, 7, 9, 5}.
// Now each host gets 30 of its own, and the 6 x 4 that were blocked must be recorded.
func TestDeepBudgetFourHostsEachGetTheirShare(t *testing.T) {
	hits := &deepHits{}
	var targets []string
	for i := 0; i < 4; i++ {
		targets = append(targets, deepSPA(t, fmt.Sprintf("spa%d", i), 35, hits).URL+"/")
	}
	c := runDeepCrawl(t, targets)

	per := deepFetches(hits)
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("spa%d", i)
		if per[name] < 25 {
			t.Errorf("%s was only deep-mined %d times, the per-host share is not working (per site: %v)", name, per[name], per)
		}
		if per[name] > deepHostShare {
			t.Errorf("%s was deep-mined %d times, over the per-host share %d", name, per[name], deepHostShare)
		}
	}
	used, over, limit, _ := c.DeepBudget()
	sum := 0
	for _, n := range per {
		sum += n
	}
	if used != sum {
		t.Errorf("the admitted count in the ledger %d does not match the %d the server actually saw", used, sum)
	}
	if want := 4 * (36 - deepHostShare); over != want {
		t.Errorf("demand 4 x 36, supply 4 x %d, %d that never got its turn should be recorded, got %d", deepHostShare, want, over)
	}
	if used > limit {
		t.Errorf("admitted %d, over the global cap %d", used, limit)
	}
}

// control case: with a single host and enough slots, the deep-mining request list is exactly as it
// was before, nothing added and nothing missing.
func TestDeepBudgetSingleHostUnchangedWhenNotExhausted(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 20, hits)
	c := runDeepCrawl(t, []string{srv.URL + "/"})

	var got []string
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			got = append(got, f[1])
		}
	}
	sort.Strings(got)
	want := []string{"/static/app.js.map"}
	for i := 0; i < 20; i++ {
		want = append(want, fmt.Sprintf("/static/chunk-%02d.js", i))
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the deep-mining request list changed:\n  want %v\n  got  %v", want, got)
	}
	used, over, _, _ := c.DeepBudget()
	if used != 21 || over != 0 {
		t.Errorf("when the ceiling is not hit it should be used=21 over=0, got used=%d over=%d", used, over)
	}
}

// The bytes deep-mining fetched back must be accounted for, otherwise the cumulative-size gate has
// no numbers to look at.
func TestDeepBudgetCountsFetchedBytes(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 3, hits)
	c := runDeepCrawl(t, []string{srv.URL + "/"})
	c.mu.Lock()
	bytes := c.deepAcct.bytes
	c.mu.Unlock()
	if bytes <= 0 {
		t.Error("the bytes deep-mining fetched back were not accounted for")
	}
}

// control case: when a single host demands more than 30, what is admitted is still the original 30
// (the source map plus the first 29 chunks), the only difference being that there is now one extra
// line of explanation: how many went unread.
func TestDeepBudgetSingleHostStillCappedAtThirtyButReported(t *testing.T) {
	hits := &deepHits{}
	srv := deepSPA(t, "solo", 38, hits) // 39 demands in all with the source map (a single script recognises at most 40 chunks, do not run into that one)
	c := runDeepCrawl(t, []string{srv.URL + "/"})

	var got []string
	for _, h := range hits.list() {
		f := strings.Fields(h)
		if strings.HasPrefix(f[1], "/static/chunk-") || f[1] == "/static/app.js.map" {
			got = append(got, f[1])
		}
	}
	sort.Strings(got)
	want := []string{"/static/app.js.map"}
	for i := 0; i < 29; i++ {
		want = append(want, fmt.Sprintf("/static/chunk-%02d.js", i))
	}
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("the admitted list when a single host hits the ceiling changed:\n  want %v\n  got  %v", want, got)
	}
	if _, over, _, _ := c.DeepBudget(); over != 9 {
		t.Errorf("30 of 39 demands admitted, 9 that never got its turn should be recorded, got %d", over)
	}
}
