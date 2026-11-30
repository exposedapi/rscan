package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The data-* attributes that hold a URL are not just dataURLAttr's nine exact names.
//
// Measured on 24 real pages: gov.uk's data-source-url=/api/search/autocomplete.json and
// data-ga4-search-url=/search/all, one retail site's data-cmp-config-cart-url,
// a dozen kinds of data-*-url on one page of the portal. These are the application's own APIs, and
// nowhere else on the page mentions them.
// They are topped up here by name suffix, but telemetry noise has to be kept out: the portal's home page
// had 116 data-nlog-target-url and 40 data-ie-url, almost all of them telemetry copies of an <a href>.

// A data-* URL whose name ends in -url/-uri/-endpoint/-api/-href is to be taken, and one with parameters
// has to keep its parameters.
func TestDataAttrNameSuffixLinks(t *testing.T) {
	names := []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-cmp-config-cart-url",
		"data-ga4-search-url", "data-ajax-url", "data-api-url", "data-load-url", "data-remote-endpoint",
		"data-uri", "data-api", "data-nav-href", "data-Search-Suggest-URL",
	}
	// One name per page: each page has only dataURLExtraCap slots, and put together they would squeeze
	// each other.
	for i, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/%s?p=1"></div></body></html>`, n, daName(i))
		want := "https://a.com/e/" + daName(i) + "?p=1"
		if links := linksOf(t, "https://a.com/", body); len(links) != 1 || links[0] != want {
			t.Errorf("%s should take only %s, got %v", n, want, links)
		}
	}
}

// The ones that must not be taken: framework attributes, names with no URL-ish suffix, run-together
// names, template placeholders, JSON, plain text, static assets, media tags. One whose name is right but
// whose value is not path-like is not taken either.
func TestDataAttrNameSuffixRejects(t *testing.T) {
	body := `<html><body>
<div data-controller="c" data-c-url-value="/r/stimulus?x=1"></div>
<div data-source="/r/plain-source?x=1"></div>
<div data-config='{"url":"/r/json-config?x=1"}'></div>
<div data-userinfourl="/r/userinfo?x=1" data-lightboxsrc="/r/lightbox?x=1"></div>
<div data-url-template="/r/url-template?x=1" data-urlish="/r/urlish?x=1"></div>
<button hx-get="/r/hx-get?x=1" hx-post="/r/hx-post">x</button>
<a ng-href="/r/ng-href?x=1" routerLink="/r/router">x</a>
<turbo-frame id="f" src="/r/turbo?x=1"></turbo-frame>
<div data-search-url="{q}" data-source-url="{{tpl}}" data-load-url="${id}"></div>
<div data-api-url="[{&quot;a&quot;:1}]" data-ajax-url="just some text" data-x-url="javascript:void(0)"></div>
<div data-logo-url="/r/logo.png" data-theme-url="/r/theme.css?v=3" data-pdf-url="/r/guide.pdf"></div>
<div data-id="12345" data-index="7" data-count-url="12345"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		t.Errorf("should not have been accepted but was: %s", l)
	}
}

// The old whitelist of exact names is kept exactly as it was: booked in on the spot, taking none of the
// extra slots, and not bound by the slot cap.
func TestDataAttrExactWhitelistStillWorks(t *testing.T) {
	names := []string{"href", "url", "src", "link", "target-url", "action", "endpoint", "path", "route"}
	var b strings.Builder
	b.WriteString("<html><body>")
	for i, n := range names {
		fmt.Fprintf(&b, `<div data-%s="/w/%d?q=1"></div>`, n, i)
	}
	// far more exact-name URLs than the extra slot cap, and not one of them may be missing
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-url="/w/many/%s"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://a.com/", b.String())
	for i, n := range names {
		want := fmt.Sprintf("https://a.com/w/%d?q=1", i)
		if !hasLink(links, want) {
			t.Errorf("data-%s did not take %s, got %v", n, want, links)
		}
	}
	if len(links) != len(names)+dataURLExtraCap*3 {
		t.Errorf("the number of exact-name URLs changed: want %d, got %d", len(names)+dataURLExtraCap*3, len(links))
	}
}

// Slots: at most dataURLExtraCap URLs recognised by their name suffix may be added per page, first come
// first served in document order, and they always come after the links from the other sources, leaving
// the relative order of the existing links unaffected.
func TestDataAttrExtraCapAndOrder(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/first">1</a>`)
	for i := 0; i < dataURLExtraCap*4; i++ {
		fmt.Fprintf(&b, `<div data-item-url="/x/n%s"></div>`, daName(i))
	}
	b.WriteString(`<a href="/last">2</a></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())

	if len(links) != 2+dataURLExtraCap {
		t.Fatalf("should be 2 a links plus %d extra URLs, got %d: %v", dataURLExtraCap, len(links), links)
	}
	if links[0] != "https://a.com/first" || links[1] != "https://a.com/last" {
		t.Errorf("the order of the existing links was disturbed: %v", links[:2])
	}
	for i := 0; i < dataURLExtraCap; i++ {
		want := "https://a.com/x/n" + daName(i)
		if links[2+i] != want {
			t.Errorf("extra URL number %d should be %s, got %s", i, want, links[2+i])
		}
	}
}

// A portal-style page: the hundreds of telemetry attributes are all copies of an <a href>, the attribute
// may come before the a or after it, and not one new URL should turn up -- the output is word for word
// identical to the output with those attributes removed.
func TestDataAttrTelemetryDuplicatesAddNothing(t *testing.T) {
	var with, without strings.Builder
	head, tail := "<html><body>", "</body></html>"
	with.WriteString(head)
	without.WriteString(head)
	for i := 0; i < 116; i++ {
		// the form with the attribute first and the a after: the telemetry attribute appears before the href
		fmt.Fprintf(&with, `<div data-nlog-target-url="/post/%s?from=nlog"></div>`, daName(i))
	}
	for i := 0; i < 116; i++ {
		fmt.Fprintf(&with, `<a href="/post/%s?from=nlog" data-nlog-target-url="/post/%s?from=nlog">t</a>`, daName(i), daName(i))
		fmt.Fprintf(&without, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
	}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&with, `<span data-ie-url="/post/%s?from=nlog"></span>`, daName(i))
	}
	with.WriteString(tail)
	without.WriteString(tail)

	got := linksOf(t, "https://a.com/", with.String())
	want := linksOf(t, "https://a.com/", without.String())
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("telemetry copies must not bring in any new URL: %d extra (%d vs %d)", len(got)-len(want), len(got), len(want))
	}
}

// A telemetry attribute coming before the <a> must not take a slot either: the slots only count "URLs
// that were not yet on the page when they were booked in", so the candidates have to wait until the
// whole page has been walked and then be handled together. Otherwise the first dataURLExtraCap copies
// would eat the slots up and the real endpoint further down could not get in.
func TestDataAttrDuplicatesOfLaterLinksDoNotUseCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-feed-url="/post/%s?from=nlog"></div>`, daName(i))
	}
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
	}
	b.WriteString(`<div data-feed-endpoint="/api/only-here.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if !hasLink(links, "https://a.com/api/only-here.json") {
		t.Errorf("the real endpoint coming after the telemetry copies was squeezed out, got %d: %v", len(links), links)
	}
	if len(links) != dataURLExtraCap*3+1 {
		t.Errorf("should be %d a links plus 1 real endpoint, got %d", dataURLExtraCap*3, len(links))
	}
}

// Deduplication goes by endpoint signature: a pile of values for the same endpoint takes only one slot,
// and an endpoint already present elsewhere on the page takes no slot.
func TestDataAttrExtraDedupesByEndpoint(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/search?q=hello">s</a>`)
	for i := 0; i < 10; i++ {
		// the same endpoint as the a above, only the parameter value differs
		fmt.Fprintf(&b, `<div data-suggest-url="/search?q=v%d"></div>`, i)
	}
	for i := 0; i < 10; i++ {
		// this batch is all the same endpoint as each other, but nowhere else on the page has mentioned it
		fmt.Fprintf(&b, `<div data-items-url="/share/pin?sm=s%d&where=w"></div>`, i)
	}
	b.WriteString(`<div data-feed-endpoint="/api/real.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	want := []string{
		"https://a.com/search?q=hello",
		"https://a.com/share/pin?sm=s0&where=w",
		"https://a.com/api/real.json",
	}
	if strings.Join(links, "\n") != strings.Join(want, "\n") {
		t.Errorf("the result of deduplicating by endpoint is wrong\ngot: %q\nwant: %q", links, want)
	}
}

// daName generates a three-letter number containing no digits: digits get folded into a placeholder by
// the endpoint signature, and what the test wants is "different endpoints".
func daName(i int) string {
	return string([]rune{'a' + rune(i/676%26), 'a' + rune(i/26%26), 'a' + rune(i%26)})
}

// However many candidates there are, only dataURLExtraCap are booked in, so a page with a few thousand
// attributes of this kind does not blow the result up.
func TestDataAttrExtraStaysWithinCapOnHugePages(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraScanCap*8; i++ {
		fmt.Fprintf(&b, `<div data-items-url="/big%s/x"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != dataURLExtraCap {
		t.Errorf("however many candidates there are, only %d are booked in, got %d", dataURLExtraCap, len(links))
	}
}

// Gathering the candidates has a cap of its own too (purely to protect memory): the attributes after the
// first dataURLExtraScanCap candidates are no longer considered.
// Here the leading candidates are all made copies of something present elsewhere, so the real endpoint
// in position Cap can still get in, and one position further on it is discarded -- the cap is
// deliberate, and changing it means changing this test along with it.
func TestDataAttrExtraScanCapBoundary(t *testing.T) {
	page := func(dups int) string {
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < dups; i++ {
			fmt.Fprintf(&b, `<a href="/dup%s">d</a>`, daName(i))
		}
		for i := 0; i < dups; i++ {
			fmt.Fprintf(&b, `<div data-list-url="/dup%s"></div>`, daName(i))
		}
		b.WriteString(`<div data-detail-url="/the-real-endpoint"></div></body></html>`)
		return b.String()
	}
	const real = "https://a.com/the-real-endpoint"
	if !hasLink(linksOf(t, "https://a.com/", page(dataURLExtraScanCap-1)), real) {
		t.Errorf("candidate number %d should still be able to get in", dataURLExtraScanCap)
	}
	if hasLink(linksOf(t, "https://a.com/", page(dataURLExtraScanCap)), real) {
		t.Errorf("candidate number %d is already past the candidate-gathering cap and should not get in", dataURLExtraScanCap+1)
	}
}

// The relative form, the protocol-relative form and the cross-host form all have to resolve correctly
// against the page URL.
func TestDataAttrExtraResolvesRelativeAndAbsolute(t *testing.T) {
	body := `<html><body>
<div data-list-url="./rel?x=1" data-items-url="../up?x=1" data-feed-url="//cdn.a.com/proto?x=1" data-api-url="https://other.example/abs?x=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/dir/page", body)
	for _, want := range []string{
		"https://a.com/dir/rel?x=1", "https://a.com/up?x=1",
		"https://cdn.a.com/proto?x=1", "https://other.example/abs?x=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("did not resolve %s, got %v", want, links)
		}
	}
}

// ---------- end-to-end ----------

// The crawler really runs through once: the endpoints inside attributes like data-search-url have to be
// fetched, and their parameters have to be registered as injection points.
func TestCrawlerFollowsDataURLNameSuffix(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<input data-search-url="/s/da-search?q_ds=1" name="q">
<div data-source-url="/api/da-source.json?term_ds=1"></div>
<div data-autocomplete-url="/s/da-auto?ac_ds=1"></div>
<div data-cmp-config-cart-url="/s/da-cart?cart_ds=1"></div>
<div data-c-url-value="/s/da-stimulus?st_ds=1"></div>
<div data-theme-url="/s/da-theme.css?v=3"></div>
<img data-image-url="/s/da-img?img_ds=1">
</body></html>`)
			return
		}
		fmt.Fprint(w, "<html><body>ok</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := crawlStaticFarm(t, srv)

	hit := func(p string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, h := range hits {
			if h == p || strings.HasPrefix(h, p+"?") {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/s/da-search", "/api/da-source.json", "/s/da-auto", "/s/da-cart"} {
		if !hit(p) {
			t.Errorf("the endpoint %s inside a data-*-url was not fetched, matches: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/da-stimulus", "/s/da-theme.css", "/s/da-img"} {
		if hit(p) {
			t.Errorf("%s should not have been fetched but was", p)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_ds", "term_ds", "ac_ds", "cart_ds"} {
		if !got[name] {
			t.Errorf("parameter %s was not registered as an injection point", name)
		}
	}
	for _, name := range []string{"st_ds", "v", "img_ds"} {
		if got[name] {
			t.Errorf("parameter %s should not have been registered but appears among the injection points", name)
		}
	}
}
