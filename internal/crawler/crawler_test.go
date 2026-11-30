package crawler

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
)

func runCrawler(t *testing.T) (*Crawler, *testapp.App, string) {
	t.Helper()
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0 // no rate limit on the local practice target, so the test runs faster
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}

	c := New(cfg, httpx.New(cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	return c, app, srv.URL
}

// TestCrawlerNeverTouchesDangerousEndpoints is the most important one of all.
// The scanner visiting a logout or delete endpoint is a production incident in a real environment.
func TestCrawlerNeverTouchesDangerousEndpoints(t *testing.T) {
	_, app, _ := runCrawler(t)
	if got := app.DangerousHits(); got != 0 {
		t.Fatalf("destructive endpoints were visited %d times, must be 0", got)
	}
}

func TestCrawlerFindsQueryParams(t *testing.T) {
	c, _, _ := runCrawler(t)
	want := map[string]bool{
		"/reflect/text":     false,
		"/reflect/attr":     false,
		"/reflect/js":       false,
		"/reflect/textarea": false,
		"/safe/escaped":     false,
	}
	for _, p := range c.Points() {
		for path := range want {
			if strings.Contains(p.Base.URL, path) && p.Name == "q" && p.Location == model.LocQuery {
				want[path] = true
			}
		}
	}
	for path, found := range want {
		if !found {
			t.Errorf("query parameter q on %s was not found", path)
		}
	}
}

func TestCrawlerFindsPostForm(t *testing.T) {
	c, _, _ := runCrawler(t)
	var text, author bool
	for _, p := range c.Points() {
		if !strings.HasSuffix(p.Base.URL, "/comment") || p.Base.Method != "POST" {
			continue
		}
		if p.Base.BodyKind != model.BodyForm {
			t.Errorf("the body kind of the POST form should be form, got %s", p.Base.BodyKind)
		}
		switch p.Name {
		case "text":
			text = true
			if p.Original != "say something" {
				t.Errorf("the default value of the textarea should be kept, got %q", p.Original)
			}
		case "author":
			author = true
			if p.Original != "guest" {
				t.Errorf("the default value of the input should be kept, got %q", p.Original)
			}
		}
	}
	if !text || !author {
		t.Errorf("not all POST form fields were found: text=%v author=%v", text, author)
	}
}

// TestEndpointDeduplication verifies that the same piece of code is not scanned over and over.
func TestEndpointDeduplication(t *testing.T) {
	sigs := map[string]bool{}
	for _, in := range []struct{ method, url string }{
		{"GET", "https://a.com/order/10086/detail?id=1"},
		{"GET", "https://a.com/order/10087/detail?id=2"},
		{"GET", "https://a.com/order/99999/detail?id=3"},
	} {
		sigs[endpointSignature(in.method, in.url, []string{"id"})] = true
	}
	if len(sigs) != 1 {
		t.Errorf("numeric IDs in the path should be merged into one endpoint, got %d signatures", len(sigs))
	}

	a := endpointSignature("GET", "https://a.com/search", []string{"q", "page"})
	b := endpointSignature("GET", "https://a.com/search", []string{"page", "q"})
	if a != b {
		t.Error("a different parameter order should not produce a different signature")
	}
	c := endpointSignature("POST", "https://a.com/search", []string{"q", "page"})
	if a == c {
		t.Error("a different request method should produce a different signature")
	}
}

func TestSkipParamsRespected(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.pointsFromURL("https://a.com/form?csrf_token=abc&q=1")

	query := 0
	path := 0
	for _, p := range c.Points() {
		if p.Name == "csrf_token" {
			t.Error("csrf_token is a skipped parameter, it should not generate an injection point")
		}
		switch p.Location {
		case model.LocQuery:
			query++
		case model.LocPath:
			path++
		}
	}
	if query != 1 {
		t.Errorf("exactly 1 query injection point should be generated, for q, got %d", query)
	}
	// the same URL also yields path injection points, which have nothing to do with skipped parameters.
	if path == 0 {
		t.Error("the same URL should yield path injection points at the same time")
	}
}

func TestDangerousLinkDetection(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"https://a.com/logout", "https://a.com/account/delete?id=1",
		"https://a.com/user/reset-password", "https://a.com/items/remove/5",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s should be recognised as a destructive link", u)
		}
	}
	for _, u := range []string{"https://a.com/search?q=1", "https://a.com/products"} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s should not be recognised as a destructive link", u)
		}
	}
}

func TestOutOfScopeRejected(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://inside.com/"}
	cfg.AllowSubdoms = true
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	if !cfg.InScope("https://inside.com/a") {
		t.Error("the target domain itself should be in scope")
	}
	if !cfg.InScope("https://api.inside.com/a") {
		t.Error("a subdomain should be in scope")
	}
	if cfg.InScope("https://outside.com/a") {
		t.Error("an external domain must be rejected")
	}
	if cfg.InScope("https://notinside.com/a") {
		t.Error("a domain with a similar suffix must be rejected")
	}
	if cfg.InScope("javascript:alert(1)") {
		t.Error("a non-HTTP scheme must be rejected")
	}
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("URL parse failed %q: %v", raw, err)
	}
	return u
}
