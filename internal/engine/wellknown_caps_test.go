package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
)

// The two robots.txt / sitemap lines in the closing summary have to be said separately (one line
// for the target site, one line for the hosts discovered by the wildcard).
//
// The caps on the two sides are different and so is what the user should do about them: the target
// site side is "cap 500, round-robin by shape", while the discovered hosts side is "15 per host,
// 300 in total, and shrunk by the request budget as well". Merged into one sentence it cannot say
// which side was truncated or which side a number belongs to.
// These two lines originally had no assertion at all: delete one of them, or merge them into one,
// and the whole test set would still not go red.

// wkCapsSite brings up a site: its robots.txt has robotsDirs mutually different directories, and
// its sitemap.xml has sitemapURLs URLs of one and the same template.
func wkCapsSite(t *testing.T, robotsDirs, sitemapURLs int) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			var b strings.Builder
			for i := 0; i < robotsDirs; i++ {
				fmt.Fprintf(&b, "Disallow: /area%02d/\n", i)
			}
			fmt.Fprint(w, b.String())
		case "/sitemap.xml":
			if sitemapURLs == 0 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			var b strings.Builder
			b.WriteString(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
			for i := 0; i < sitemapURLs; i++ {
				fmt.Fprintf(&b, "<url><loc>%s/item/%d</loc></url>", srv.URL, 1000+i)
			}
			b.WriteString(`</urlset>`)
			fmt.Fprint(w, b.String())
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>home</body></html>")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>leaf</body></html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// wkCapsReport runs a crawl once (the target plus one host discovered by the wildcard) and then
// takes the closing summary.
func wkCapsReport(t *testing.T, target, discovered *httptest.Server) string {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target.URL + "/"}
	cfg.SeedURLs = []string{discovered.URL + "/"}
	cfg.MaxDepth = 0
	cfg.MaxPages = 3 // only to fetch fewer pages: the ledger for reading robots.txt / sitemap is already written before the crawl
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	return sink.joined()
}

var (
	wkTargetLine = regexp.MustCompile(`(?m)^.*the target site robots\.txt / sitemap.*$`)
	// The wildcard side of the sentence may read either way round in English ("the wildcard-
	// discovered hosts' robots.txt / sitemap" or "the robots.txt / sitemap of the hosts discovered
	// by the wildcard"), so both orders are accepted; what matters is that the line names the
	// wildcard side and nothing else does.
	wkHostLine = regexp.MustCompile(`(?m)^(?:.*wildcard.*robots\.txt / sitemap|.*robots\.txt / sitemap.*wildcard).*$`)
	wkCountRe  = regexp.MustCompile(`(\d+) (?:more )?entries`)
)

// wkLineCount takes the N of "N entries" out of a line; it returns -1 when there is none.
func wkLineCount(line string) int {
	m := wkCountRe.FindStringSubmatch(line)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// Both sides truncated: the two lines each say their own thing, with their own numbers, and there
// are two of them.
func TestReportCapsSaysTargetAndDiscoveredWellKnownSeparately(t *testing.T) {
	target := wkCapsSite(t, 0, 620) // 620 URLs of one and the same template, adoption cap 500
	host := wkCapsSite(t, 22, 0)    // 22 mutually different directories, per-host entry cap 15
	out := wkCapsReport(t, target, host)

	tl, hl := wkTargetLine.FindString(out), wkHostLine.FindString(out)
	if tl == "" {
		t.Fatalf("the closing summary is missing the target site robots.txt / sitemap line:\n%s", out)
	}
	if hl == "" {
		t.Fatalf("the closing summary is missing the robots.txt / sitemap line for the hosts discovered by the wildcard:\n%s", out)
	}
	if tl == hl {
		t.Errorf("the two lines should be said separately, yet they are the same line: %q", tl)
	}
	if strings.Contains(tl, "wildcard") || strings.Contains(hl, "target site") {
		t.Errorf("each line should only say its own side:\n  %q\n  %q", tl, hl)
	}
	// Each line carries its own number: what was dropped on the target site side (620 - 500) is
	// more than what was dropped on the discovered hosts side (22 - 15), and they must not cross.
	nt, nh := wkLineCount(tl), wkLineCount(hl)
	if nt <= 0 || nh <= 0 {
		t.Fatalf("both lines must carry the number of entries not adopted: target %d, host %d:\n%s", nt, nh, out)
	}
	if nt <= nh {
		t.Errorf("the entries the target site did not adopt (about %d) should be more than the discovered host's (about %d), the numbers look crossed:\n%s", nt, nh, out)
	}
	if !strings.Contains(out, "truncated by a cap") {
		t.Errorf("robots / sitemap entries went unadopted because of the adoption cap, so the heading should be truncated by a cap:\n%s", out)
	}
}

// Only the target site truncated: the discovered hosts line should not appear (saying it when no
// discovered host dropped anything only misleads).
func TestReportCapsOnlyTargetWellKnownTruncated(t *testing.T) {
	target := wkCapsSite(t, 0, 620)
	host := wkCapsSite(t, 3, 0) // 3 entries, nowhere near the cap of 15 per host
	out := wkCapsReport(t, target, host)
	if wkTargetLine.FindString(out) == "" {
		t.Errorf("the target site was truncated, so the summary should have its line:\n%s", out)
	}
	if l := wkHostLine.FindString(out); l != "" {
		t.Errorf("the discovered host dropped no entry, so it should not be mentioned: %q", l)
	}
}

// Only the discovered hosts truncated: the target site line should not appear.
func TestReportCapsOnlyDiscoveredWellKnownTruncated(t *testing.T) {
	target := wkCapsSite(t, 0, 10)
	host := wkCapsSite(t, 22, 0)
	out := wkCapsReport(t, target, host)
	if wkHostLine.FindString(out) == "" {
		t.Errorf("the discovered host was truncated, so the summary should have its line:\n%s", out)
	}
	if l := wkTargetLine.FindString(out); l != "" {
		t.Errorf("the target site dropped no entry, so it should not be mentioned: %q", l)
	}
}

// Nothing truncated at all: the closing summary says not a word.
func TestReportCapsSilentWhenWellKnownFitsEverywhere(t *testing.T) {
	target := wkCapsSite(t, 0, 10)
	host := wkCapsSite(t, 3, 0)
	out := wkCapsReport(t, target, host)
	if wkTargetLine.FindString(out) != "" || wkHostLine.FindString(out) != "" {
		t.Errorf("no entry was dropped, so robots / sitemap should not be mentioned:\n%s", out)
	}
}
