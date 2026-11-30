package crawler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

func passiveCrawler(t *testing.T) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg, httpx.New(cfg))
}

// TestAbsorbPassiveCollapsesTemplates is the core case for the merging.
//
// A content site can have tens of thousands of records in the archives, the overwhelming majority of
// them different instances of the same piece of template code.
// Without merging, the request budget would be spent entirely on repeated labour and not one of the
// genuinely distinct entries on the site would get its turn.
func TestAbsorbPassiveCollapsesTemplates(t *testing.T) {
	var raw []string
	for i := 1; i <= 3000; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/article/%d", i))
	}
	_, st := passiveCrawler(t).AbsorbPassive(raw)

	if st.Distinct != 1 {
		t.Errorf("three thousand detail pages go through the same template, they should merge into 1 endpoint, got %d", st.Distinct)
	}
	if st.Seeds > maxPassivePerEndpoint {
		t.Errorf("at most %d instances are kept per endpoint, got %d", maxPassivePerEndpoint, st.Seeds)
	}
}

// TestAbsorbPassivePrefersParameterized checks that the endpoints with parameters are saved first
// when the cap is exceeded.
//
// When the archive item count far exceeds the budget a part of it inevitably has to be dropped.
// Dropping in the order encountered amounts to random sampling, and the endpoints with parameters
// are the places that can be injected, so they must be saved first.
func TestAbsorbPassivePrefersParameterized(t *testing.T) {
	c := passiveCrawler(t)
	c.MaxPassiveEndpoints = 10

	var raw []string
	// First put in a batch of static pages with no parameters, so they come first in traversal order
	for i := 0; i < 200; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/page-%c%c", 'a'+byte(i/26), 'a'+byte(i%26)))
	}
	// Then put in a small number with parameters
	for i := 0; i < 5; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/search-%d?q=x&lang=fr", i))
	}

	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints != 10 {
		t.Fatalf("should adopt 10 endpoints, got %d", st.Endpoints)
	}
	withQ := 0
	for _, s := range seeds {
		if strings.Contains(s, "?") {
			withQ++
		}
	}
	if withQ < 5 {
		t.Errorf("the endpoints with parameters should all be saved, got only %d seeds left", withQ)
	}
	if st.Points == 0 {
		t.Error("an archive URL with parameters should produce injection points")
	}
}

// TestAbsorbPassiveRespectsScope checks that URLs outside the authorised scope are dropped.
// Whatever the archives return does not mean there is a right to scan it.
func TestAbsorbPassiveRespectsScope(t *testing.T) {
	raw := []string{
		"https://example.com/a?x=1",
		"https://api.example.com/b?x=1",
		"https://evil.com/c?x=1",
		"https://notexample.com/d?x=1",
	}
	seeds, st := passiveCrawler(t).AbsorbPassive(raw)
	if st.OutOfScope != 2 {
		t.Errorf("should drop 2 out-of-scope URLs, got %d", st.OutOfScope)
	}
	for _, s := range seeds {
		if strings.Contains(s, "evil.com") || strings.Contains(s, "notexample.com") {
			t.Errorf("an out-of-scope URL should not get into the seeds: %s", s)
		}
	}
}

func TestAbsorbPassiveDropsStaticAndDangerous(t *testing.T) {
	raw := []string{
		"https://example.com/app.js",
		"https://example.com/logo.png?v=2",
		"https://example.com/style.css",
		"https://example.com/logout?next=/",
		"https://example.com/real?q=1",
	}
	_, st := passiveCrawler(t).AbsorbPassive(raw)
	if st.Static != 3 {
		t.Errorf("should drop 3 static resources, got %d", st.Static)
	}
	if st.Dangerous != 1 {
		t.Errorf("should drop 1 destructive URL, got %d", st.Dangerous)
	}
}

func TestNormalizePassive(t *testing.T) {
	cases := map[string]string{
		"http://example.com:80/a":    "https://example.com/a",
		"https://example.com:443/a":  "https://example.com/a",
		"https://example.com/a#frag": "https://example.com/a",
		"https://example.com":        "https://example.com/",
		"//example.com/a":            "https://example.com/a",
		"ftp://example.com/a":        "",
		"not a url":                  "",
		"https://example.com/a b":    "",
	}
	for in, want := range cases {
		if got := normalizePassive(in); got != want {
			t.Errorf("normalizePassive(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPathNormalizationCollapsesIDs checks that every kind of ID in a path is normalised.
func TestPathNormalizationCollapsesIDs(t *testing.T) {
	sigs := map[string]bool{}
	for _, u := range []string{
		"https://example.com/order/1001/view",
		"https://example.com/order/99999/view",
		"https://example.com/c/7f629960-1917-4c4c-9d56-a6d84ea6d1a1/view",
		"https://example.com/c/aa629960-1917-4c4c-9d56-a6d84ea6d1b2/view",
	} {
		sigs[endpointSignature("GET", u, nil)] = true
	}
	if len(sigs) != 2 {
		t.Errorf("numeric IDs and UUIDs should each merge into one endpoint, got %d signatures", len(sigs))
	}

	if !isUUID("7f629960-1917-4c4c-9d56-a6d84ea6d1a1") {
		t.Error("a standard UUID should be recognised")
	}
	if isUUID("7f629960-1917-4c4c-9d56-a6d84ea6d1az") {
		t.Error("one containing a non-hex character is not a UUID")
	}
	if !looksRandom("zpbVRn2YlB") {
		t.Error("a long run mixing upper case, lower case and digits should be judged a random token")
	}
	for _, s := range []string{"credit-pret", "products", "my_account", "AB"} {
		if looksRandom(s) {
			t.Errorf("%q is a normal path segment, it should not be judged a random token", s)
		}
	}
}

// TestPassiveSubdomainsRespectScope checks that subdomains go through the scope gate just the same.
// A domain name turned up in certificate transparency does not mean there is a right to scan it.
func TestPassiveSubdomainsRespectScope(t *testing.T) {
	c := passiveCrawler(t)
	seeds, dropped := c.PassiveSubdomains([]string{
		"api.example.com", "www.example.com", "evil.com", "api.example.com",
	})
	if len(seeds) != 2 {
		t.Errorf("should accept 2 in-scope subdomains, got %d", len(seeds))
	}
	if dropped != 1 {
		t.Errorf("should drop 1 out-of-scope subdomain, got %d", dropped)
	}
}

func TestPassiveParamNames(t *testing.T) {
	names := PassiveParamNames([]string{
		"https://example.com/a?sessionDataKey=x&relyingParty=y",
		"https://example.com/b?tenantDomain=z",
		"https://example.com/c",
	}, 10)
	for _, want := range []string{"sessionDataKey", "relyingParty", "tenantDomain"} {
		hit := false
		for _, n := range names {
			if n == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("should mine out the parameter name %s, got %v", want, names)
		}
	}
}

// TestWildcardTargetParsing checks the recognition of a wildcard target and the extraction of its
// domain name.
func TestWildcardTargetParsing(t *testing.T) {
	wildcards := map[string]string{
		"*.example.com":         "example.com",
		"https://*.example.com": "example.com",
		"http://*.example.com/": "example.com",
		"*.sub.example.co.uk":   "sub.example.co.uk",
	}
	for in, want := range wildcards {
		if !IsWildcard(in) {
			t.Errorf("%q should be recognised as a wildcard target", in)
		}
		if got := WildcardDomain(in); got != want {
			t.Errorf("WildcardDomain(%q) = %q, want %q", in, got, want)
		}
	}

	for _, in := range []string{
		"example.com", "https://example.com/", "https://a.example.com/path?x=1",
	} {
		if IsWildcard(in) {
			t.Errorf("%q is not a wildcard target", in)
		}
	}
}

// TestPerHostPageCap checks the page cap for a single host.
//
// Under a wildcard scan dozens of hosts share one global page budget, and any one content site among
// them can eat the budget up, leaving the remaining hosts without a turn even at their home page.
func TestPerHostPageCap(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	cfg.MaxPages = 1000
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))
	c.MaxPagesPerHost = 3

	var links []string
	for i := 0; i < 40; i++ {
		links = append(links, fmt.Sprintf("https://big.example.com/p%d", i))
	}
	for i := 0; i < 5; i++ {
		links = append(links, fmt.Sprintf("https://small.example.com/q%d", i))
	}

	next := c.collect(links)

	perHost := map[string]int{}
	for _, u := range next {
		perHost[hostOfURL(u)]++
	}
	if perHost["big.example.com"] > 3 {
		t.Errorf("a single host gets at most 3 pages, got %d", perHost["big.example.com"])
	}
	if perHost["small.example.com"] == 0 {
		t.Error("after a large site eats up the quota, the other hosts should still have a chance of being fetched")
	}
}

func TestPerHostCapDisabledByDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg, httpx.New(cfg))

	var links []string
	for i := 0; i < 20; i++ {
		links = append(links, fmt.Sprintf("https://a.example.com/p%d", i))
	}
	if n := len(c.collect(links)); n < 20 {
		t.Errorf("with no per-host cap set there should be no limiting, only %d were left", n)
	}
}
