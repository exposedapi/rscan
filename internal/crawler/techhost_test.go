package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/fingerprint"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

const c2WPMarkup = `<html><head><link rel="stylesheet" href="/wp-content/themes/x/style.css"></head><body>blog</body></html>`

// c2LogSink collects the log lines the crawler prints.
type c2LogSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *c2LogSink) log(f string, a ...any) {
	l.mu.Lock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}

func (l *c2LogSink) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// c2QueryPoints returns the query injection points that fall under a given host prefix, in the form "/wp-login.php redirect_to".
func c2QueryPoints(c *Crawler, hostPrefix string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range c.Points() {
		if p.Location != model.LocQuery || !strings.HasPrefix(p.Base.URL, hostPrefix) {
			continue
		}
		k := strings.TrimPrefix(p.Base.URL, hostPrefix) + " " + p.Name
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func c2WPResponse() *httpx.Response {
	return &httpx.Response{
		Status:      200,
		Header:      http.Header{},
		Body:        []byte(c2WPMarkup),
		ContentType: "text/html",
	}
}

// The same product sits on three hosts in one scan: every host should register its known entries.
//
// noteTech used to deduplicate by product name once and for all, so the entries were registered on
// the first host only -- yet each host is its own independent deployment, and nobody ever asked for
// the wp-login.php on the other two hosts.
func TestTechEntriesRegisteredOnEveryHost(t *testing.T) {
	mk := func() *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, c2WPMarkup)
		}))
		t.Cleanup(s.Close)
		return s
	}
	a, b, c3 := mk(), mk(), mk()

	var sink c2LogSink
	cw := c2CrawlWith(t, []string{a.URL + "/"}, func(cfg *config.Config) {
		cfg.SeedURLs = []string{b.URL + "/", c3.URL + "/"}
		cfg.AllowHosts = []string{"127.0.0.1"}
	}, sink.log)

	want := []string{
		"/ s",
		"/wp-admin/admin-ajax.php action",
		"/wp-admin/admin-ajax.php s",
		"/wp-login.php action",
		"/wp-login.php loggedout",
		"/wp-login.php redirect_to",
	}
	for name, srv := range map[string]*httptest.Server{"A": a, "B": b, "C": c3} {
		got := c2QueryPoints(cw, srv.URL)
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("entry injection points on host %s = %v, want %v", name, got, want)
		}
	}

	// Techs is the report keyed by product name and its basis is unchanged: three hosts still give just one row.
	techs := cw.Techs()
	if len(techs) != 1 || techs["WordPress"] == "" {
		t.Errorf("Techs() should have the WordPress item only, got %v", techs)
	}
	// The log prints one line only the first time something is identified, it does not repeat with the number of hosts.
	if n := sink.count("identified WordPress"); n != 1 {
		t.Errorf("\"identified WordPress\" should be printed 1 time only, got %d times: %v", n, sink.lines)
	}
}

// c2CrawlWith is the same as c2Crawl, only it hooks up the log before the run.
func c2CrawlWith(t *testing.T, targets []string, tune func(*config.Config), logf func(string, ...any)) *Crawler {
	t.Helper()
	return c2CrawlHook(t, targets, tune, func(c *Crawler) { c.Log = logf })
}

// Single-host control: a few more pages on the same host matching the same product should not be registered again, and should not be logged again either.
func TestTechEntriesRegisteredOncePerHost(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var sink c2LogSink
	c.Log = sink.log

	base := mustURLC2(t, "https://a.example.com/blog/1")
	first := c.noteTech(base, c2WPResponse())
	if len(first) != len(fingerprint.EntriesFor("WordPress")) {
		t.Fatalf("the first time should return all %d WordPress entries, got %v", len(fingerprint.EntriesFor("WordPress")), first)
	}
	pointsAfterFirst := len(c.Points())
	if pointsAfterFirst == 0 {
		t.Fatal("entries with parameters should be registered as injection points")
	}

	// another page on the same host (different path, same host) matches again
	if again := c.noteTech(mustURLC2(t, "https://a.example.com/blog/2"), c2WPResponse()); len(again) != 0 {
		t.Errorf("entries should not be registered again on the same host, yet %v came back", again)
	}
	if n := len(c.Points()); n != pointsAfterFirst {
		t.Errorf("the injection point count changed on the same host: %d -> %d", pointsAfterFirst, n)
	}
	if n := sink.count("identified WordPress"); n != 1 {
		t.Errorf("the log should be printed 1 time only, got %d times", n)
	}
}

// Direct-call version: each host registers once, the report still has one item only, the log still has one line only.
func TestTechEntriesPerHostDirect(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	var sink c2LogSink
	c.Log = sink.log

	entries := len(fingerprint.EntriesFor("WordPress"))
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		got := c.noteTech(mustURLC2(t, "https://"+h+"/"), c2WPResponse())
		if len(got) != entries {
			t.Errorf("%s: should return %d entries, got %d", h, entries, len(got))
		}
		for _, u := range got {
			if !strings.HasPrefix(u, "https://"+h+"/") {
				t.Errorf("%s: the entry address should land on this host, got %s", h, u)
			}
		}
		if pts := c2QueryPoints(c, "https://"+h); len(pts) != 6 {
			t.Errorf("%s: should have 6 entry query injection points, got %v", h, pts)
		}
	}
	if techs := c.Techs(); len(techs) != 1 {
		t.Errorf("Techs() should have 1 item only, got %v", techs)
	}
	if n := sink.count("identified"); n != 1 {
		t.Errorf("\"identified\" should be printed 1 line only, got %d lines: %v", n, sink.lines)
	}
	// the evidence kept is the one from the first sighting
	if !strings.Contains(c.Techs()["WordPress"], "wp-content") {
		t.Errorf("the evidence should have been kept, got %q", c.Techs()["WordPress"])
	}
}

// A different port is a different service, each registers on its own.
func TestTechEntriesPerHostIncludesPort(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	entries := len(fingerprint.EntriesFor("WordPress"))
	if n := len(c.noteTech(mustURLC2(t, "https://a.example.com:8443/"), c2WPResponse())); n != entries {
		t.Errorf(":8443 should register %d entries, got %d", entries, n)
	}
	if n := len(c.noteTech(mustURLC2(t, "https://a.example.com/"), c2WPResponse())); n != entries {
		t.Errorf("the same-named host on the default port is another service, should register %d entries, got %d", entries, n)
	}
	// hostname case makes no difference
	if n := len(c.noteTech(mustURLC2(t, "https://A.Example.com/"), c2WPResponse())); n != 0 {
		t.Errorf("a difference in hostname case should not count as a new host, yet %d entries came back", n)
	}
}

// Different products identified one after another on the same host: each product registers on its own, neither takes the other's slots.
func TestTechEntriesDistinctProductsOnSameHost(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	base := mustURLC2(t, "https://a.example.com/")

	wp := c.noteTech(base, c2WPResponse())
	drupal := c.noteTech(base, &httpx.Response{
		Status: 200,
		Header: http.Header{"X-Generator": []string{"Drupal 10"}},
		Body:   []byte("<html></html>"), ContentType: "text/html",
	})
	if len(wp) != len(fingerprint.EntriesFor("WordPress")) {
		t.Errorf("WordPress entry count %d", len(wp))
	}
	if len(drupal) != len(fingerprint.EntriesFor("Drupal")) {
		t.Errorf("Drupal entry count %d, want %d", len(drupal), len(fingerprint.EntriesFor("Drupal")))
	}
	if techs := c.Techs(); len(techs) != 2 {
		t.Errorf("Techs() should have 2 items, got %v", techs)
	}
}

// Control: a blocked response, a crawler with fingerprinting turned off, and a response with no match still do nothing at all.
func TestNoteTechStillNoOpWhenExpected(t *testing.T) {
	base := mustURLC2(t, "https://a.example.com/")

	blocked := c2WPResponse()
	blocked.Blocked = true
	c := c2NewCrawler(t, "https://example.com/")
	if got := c.noteTech(base, blocked); got != nil {
		t.Errorf("a blocked response should not be identified: %v", got)
	}

	c = c2NewCrawler(t, "https://example.com/")
	c.NoFingerprint = true
	if got := c.noteTech(base, c2WPResponse()); got != nil || len(c.Techs()) != 0 {
		t.Errorf("nothing should be identified when NoFingerprint is set: %v %v", got, c.Techs())
	}

	c = c2NewCrawler(t, "https://example.com/")
	plain := &httpx.Response{Status: 200, Header: http.Header{}, Body: []byte("<html>hello</html>"), ContentType: "text/html"}
	if got := c.noteTech(base, plain); got != nil || len(c.Techs()) != 0 {
		t.Errorf("there should be nothing produced when there is no match: %v %v", got, c.Techs())
	}
}

// The cost cap for a single product in the entry table.
//
// These numbers are "loose caps", not a copy of the entry table's current state: the largest
// product today (WSO2) is 8 pages and 19 points, so some headroom was left here. Adding a slightly
// larger product to the fingerprint table later should not make this test go red for no apparent
// reason; only when a product shows up that "fetches a dozen more pages and injects dozens more
// points for every extra matching host" is it worth stopping to think about how many hosts a
// wildcard scan would multiply it by.
const (
	sanePagesPerProduct  = 12 // the extra pages one product makes each matching host fetch (= the entry count)
	saneParamsPerEntry   = 8  // the number of parameters registered on a single entry
	sanePointsPerProduct = 30 // the extra query injection points one product registers on each matching host
)

// The extra cost of each product on each matching host must be bounded, the caps are the constants above.
// The actual per-product numbers are printed in the log; for the numbers quoted in noteTech's comment (WSO2 is the largest) this table is authoritative.
func TestKnownEntriesCostBounds(t *testing.T) {
	var rows []string
	for _, tech := range fingerprint.KnownTechs() {
		es := fingerprint.EntriesFor(tech)
		params := 0
		for _, e := range es {
			params += len(e.Params)
			if len(e.Params) > saneParamsPerEntry {
				t.Errorf("%s entry %s has %d parameters, over the cap %d", tech, e.Path, len(e.Params), saneParamsPerEntry)
			}
		}
		if len(es) > sanePagesPerProduct {
			t.Errorf("%s has %d entries, that many extra pages are fetched for every extra matching host, over the cap %d", tech, len(es), sanePagesPerProduct)
		}
		if params > sanePointsPerProduct {
			t.Errorf("%s has %d query injection points in total, over the cap %d", tech, params, sanePointsPerProduct)
		}
		rows = append(rows, fmt.Sprintf("%s: %d entries (%d extra pages fetched per extra matching host), %d query injection points", tech, len(es), len(es), params))
	}
	sort.Strings(rows)
	t.Logf("the extra cost per matching host:\n  %s", strings.Join(rows, "\n  "))
}

func mustURLC2(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
