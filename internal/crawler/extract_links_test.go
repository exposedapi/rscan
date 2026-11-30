package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func linksOf(t *testing.T, base, body string) []string {
	t.Helper()
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	return Extract(u, []byte(body)).Links
}

func hasLink(links []string, want string) bool {
	for _, l := range links {
		if l == want {
			return true
		}
	}
	return false
}

// What hreflang points at is often a whole set of independent applications, it must not be missed.
//
// Measured: the home page of a certain retail site carries 85 hreflang links, pointing at more than
// forty regional subdomains (ae/ar/au/eu/tn/ma/il...), each of them a complete site.
// The versions of the regional sites are often out of step, and one patch behind is an opportunity.
// The scanner originally did not look at <link> at all, so not one of these got in.
func TestHreflangLinksAreExtracted(t *testing.T) {
	body := `<html><head>
<link rel="alternate" hreflang="en-AE" href="https://ae.example.com/" />
<link rel="alternate" hreflang="es-AR" href="https://ar.example.com/" />
<link rel="canonical" href="/canonical-page" />
<link rel="next" href="/page/2" />
</head><body>no anchor tags at all</body></html>`
	links := linksOf(t, "https://www.example.com/", body)
	for _, want := range []string{
		"https://ae.example.com/", "https://ar.example.com/",
		"https://www.example.com/canonical-page", "https://www.example.com/page/2",
	} {
		if !hasLink(links, want) {
			t.Errorf("did not crawl %s, got %v", want, links)
		}
	}
}

// The base tag changes the resolution base of every relative link on the page.
//
// Missing it does not cost a few links, it makes every relative link on the page resolve to the
// wrong place -- the computed URLs look plausible but point at pages that do not exist, which is
// worse than not crawling at all.
func TestBaseHrefChangesResolution(t *testing.T) {
	body := `<html><head><base href="https://cdn.example.com/app/"></head>
<body><a href="page.html">x</a></body></html>`
	links := linksOf(t, "https://www.example.com/deep/path/", body)
	if !hasLink(links, "https://cdn.example.com/app/page.html") {
		t.Errorf("a relative link should be resolved against base, got %v", links)
	}
	if hasLink(links, "https://www.example.com/deep/path/page.html") {
		t.Error("resolving against the page URL is wrong -- the base tag exists to change exactly this")
	}
}

// The redirect target of a meta refresh must be followed.
//
// A redirect done by the front end leaves no trace in the server log, and if the crawler does not
// follow it the whole path is cut off.
func TestMetaRefreshTargetIsFollowed(t *testing.T) {
	for _, c := range []string{
		`<meta http-equiv="refresh" content="0;url=/landing">`,
		`<meta http-equiv="REFRESH" content="3; URL='/landing'">`,
		`<meta http-equiv="refresh" content="0;URL=/landing">`,
	} {
		links := linksOf(t, "https://a.com/", "<html><head>"+c+"</head></html>")
		if !hasLink(links, "https://a.com/landing") {
			t.Errorf("did not follow the redirect target: %s -> %v", c, links)
		}
	}
}

// URLs inside data-* must be taken, but only from the few names that explicitly hold a URL.
//
// Names like data-id and data-index are everywhere on a page; taking them all would flood the crawl
// queue with junk and the real links would not squeeze in.
func TestDataAttributeLinks(t *testing.T) {
	body := `<html><body>
<div data-href="/from-href">a</div>
<div data-url="/from-url">b</div>
<div data-route="/from-route">c</div>
<div data-id="12345">should not be accepted</div>
<div data-index="7">should not be accepted</div>
<div data-url="{{tplVar}}">a template placeholder should not be accepted</div>
<div data-url='[{"a":1}]'>JSON should not be accepted</div>
<div data-url="just some text">plain text should not be accepted</div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{"https://a.com/from-href", "https://a.com/from-url", "https://a.com/from-route"} {
		if !hasLink(links, want) {
			t.Errorf("did not crawl %s, got %v", want, links)
		}
	}
	for _, bad := range []string{"12345", "tplVar", "just some text"} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("%q should not have been accepted, but got %s", bad, l)
			}
		}
	}
}

// The URLs in object and embed must be taken too.
func TestObjectAndEmbedLinks(t *testing.T) {
	body := `<html><body><object data="/o.htm"></object><embed src="/e.htm"></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{"https://a.com/o.htm", "https://a.com/e.htm"} {
		if !hasLink(links, want) {
			t.Errorf("did not crawl %s, got %v", want, links)
		}
	}
}

// The four original sources must not regress because of this extension.
func TestExistingSourcesStillWork(t *testing.T) {
	body := `<html><body>
<a href="/from-a">a</a>
<area href="/from-area">
<iframe src="/from-iframe"></iframe>
<form action="/from-form"><input name=q></form>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	for _, want := range []string{"https://a.com/from-a", "https://a.com/from-area", "https://a.com/from-iframe"} {
		if !hasLink(info.Links, want) {
			t.Errorf("did not crawl %s, got %v", want, info.Links)
		}
	}
	if len(info.Forms) != 1 {
		t.Errorf("the form should still be parsed, got %d", len(info.Forms))
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
