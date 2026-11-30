package crawler

import (
	"fmt"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

func newTestCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// A templated site must not swell path injection points in proportion to the
// number of articles.
//
// What this guards is a real observation: one insurance site has more than five
// hundred blog articles, each with a different slug, and the normalisation rules
// do not recognise a slug (not a number, not hexadecimal, not a UUID), so each
// article generates three path injection points of its own, more than one
// thousand seven hundred in all -- all pointing at the same /blog/{slug}
// handler, and competing for the same request budget as the query parameter
// endpoints that are genuinely worth testing.
func TestPathPointsFoldTemplatedPaths(t *testing.T) {
	c := newTestCrawler(t, "https://blog.example.com/")

	slugs := []string{
		"recession-proof-retirement-tips", "improve-metabolism-after-40",
		"50s-retirement-planning", "4-must-have-insurances",
		"how-are-you-planning-for-retirement", "why-you-need-a-will",
		"travel-insurance-explained", "cpf-basics", "first-home-guide",
		"invest-in-your-30s",
	}
	total := 0
	for _, s := range slugs {
		r := newRequest("GET", "https://blog.example.com/blog/"+s)
		total += len(c.pathPointsFor(r))
	}

	// ten articles, threshold 4: the first few each generate their own set, after
	// that they all fold.
	// Without folding it would be 10 articles x 3 = 30.
	if total >= 30 {
		t.Fatalf("%d articles of the same template yielded %d path injection points, no folding at all", len(slugs), total)
	}
	if total > varSlotThreshold*3 {
		t.Errorf("not folded enough: %d articles yielded %d injection points, want no more than %d",
			len(slugs), total, varSlotThreshold*3)
	}
	t.Logf("%d articles of the same template -> %d path injection points (%d when unfolded)",
		len(slugs), total, len(slugs)*3)
}

// Folding must not merge genuinely different routes into one.
func TestPathPointsKeepDistinctRoutes(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")

	// first feed in enough same-template paths so that segment 1 under /blog is judged a variable segment
	for i := 0; i < varSlotThreshold+4; i++ {
		c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://x.example.com/blog/post-%d-abc", i)))
	}

	// routes with a different top-level segment must each still yield injection points
	for _, u := range []string{
		"https://x.example.com/admin/users",
		"https://x.example.com/api/v1/search",
		"https://x.example.com/shop/cart",
	} {
		if got := c.pathPointsFor(newRequest("GET", u)); len(got) == 0 {
			t.Errorf("%s is a different route, it should still yield path injection points", u)
		}
	}

	// a different segment count is a different shape too
	if got := c.pathPointsFor(newRequest("GET", "https://x.example.com/blog/author/lim-si-jie")); len(got) == 0 {
		t.Error("/blog/author/{name} has one segment more than /blog/{slug}, it is a different shape and should be tested on its own")
	}
}

// Position 0 is not folded: what the top-level segment distinguishes is
// mutually independent applications, and merging them together would leave the
// whole site with a single injection point.
func TestTopLevelSegmentNeverFolds(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	tops := []string{"blog", "admin", "api", "shop", "news", "help", "docs"}
	for _, tp := range tops {
		if got := c.pathPointsFor(newRequest("GET", "https://x.example.com/"+tp+"/index")); len(got) == 0 {
			t.Errorf("the top-level segment /%s was folded away", tp)
		}
	}
}

// When one and the same path appears again it must not be registered twice.
func TestPathPointsDedupeSameURL(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	first := len(c.pathPointsFor(newRequest("GET", "https://x.example.com/a/b/c")))
	if first == 0 {
		t.Fatal("the first time should yield injection points")
	}
	if again := len(c.pathPointsFor(newRequest("GET", "https://x.example.com/a/b/c"))); again != 0 {
		t.Errorf("the second appearance of the same path yielded %d injection points again", again)
	}
}

// Paths that normalisation already handles anyway, such as numeric IDs, still
// come to only one set after folding.
func TestNumericIDPathsStillFold(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	total := 0
	for i := 1000; i < 1010; i++ {
		total += len(c.pathPointsFor(newRequest("GET", fmt.Sprintf("https://x.example.com/product/%d", i))))
	}
	if total > 3 {
		t.Errorf("ten numeric ID paths yielded %d injection points, want them folded into one set (3)", total)
	}
}

// Folding affects dedup only, it must not change the content of the injection
// point itself.
func TestFoldedPointsStillCarryRealValues(t *testing.T) {
	c := newTestCrawler(t, "https://x.example.com/")
	pts := c.pathPointsFor(newRequest("GET", "https://x.example.com/blog/hello-world"))
	var seg1 *model.InjectionPoint
	for _, p := range pts {
		if p.Name == model.PathSegPrefix+"1" {
			seg1 = p
		}
	}
	if seg1 == nil {
		t.Fatal("missing the injection point for segment 1")
	}
	if seg1.Original != "hello-world" {
		t.Errorf("the original value recorded on the injection point is %q, want hello-world", seg1.Original)
	}
	if seg1.Base.URL != "https://x.example.com/blog/hello-world" {
		t.Errorf("the injection point base URL was altered: %s", seg1.Base.URL)
	}
}
