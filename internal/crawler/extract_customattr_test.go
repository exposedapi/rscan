package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Custom URL attributes without the data- prefix.
//
// Measured on one portal's home page: div@requesturl hung on 49 ad slots (one endpoint signature,
// ads.example.com/q?app=...), iframe/script@_src were g.example.com/r?..., /jr?..., and body@aria-url was
// the accessible version of the page (there were also 58 @_url pointing at .js static data sources, and
// one logourl pointing at a .jpg).
// The prefix rule data-*-url only covers names beginning with data-, so not one of this batch was read.
// This tier is a class of request that did not exist before the change, so its gate is only stricter
// than the data-* tier, never looser:
// the name passes the allow-list plus the action / resource word blacklist, the value is not a static
// file, media tags are excluded, and it shares the dataURLExtraCap slots with data-*.
//
// The tightening after review: that portal's requesturl is no longer read -- the word request is often an
// action endpoint on other sites (/cart/clear, /user/follow/9), so the name gate must not contain it; a
// bare url= / uri= is not taken either. Below, the read-only words ajaxurl / lazy-src / aria-url stand
// for "a legitimate form", and TestCustomURLAttributeRequestStemAndBareURLRejected guards the two that
// were taken away on its own.

func TestCustomURLAttributeWithoutDataPrefix(t *testing.T) {
	body := `<html><body aria-url="/a11y/index_a11y.html">
<div ajaxurl="/ads/q?app=1&c=2"></div>
<iframe _src="/lazy/f?x=1"></iframe>
<script _src="/ads/jr?site=1"></script>
<div ajaxUrl="/ads/mixedcase?k=1"></div>
</body></html>`
	links := linksOf(t, "https://ex.com/", body)
	for _, want := range []string{
		"https://ex.com/a11y/index_a11y.html", "https://ex.com/ads/q?app=1&c=2", "https://ex.com/lazy/f?x=1",
		"https://ex.com/ads/jr?site=1", "https://ex.com/ads/mixedcase?k=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("missing %s, Links=%v", want, links)
		}
	}
}

// The ones that must not be taken: the name itself says action / resource, or the name is not
// recognised; framework attributes; standard attributes; a value that is a static file / a template /
// not path-like; media tags.
func TestCustomURLAttributeRejects(t *testing.T) {
	body := `<html><body>
<div deleteurl="/r/delete-it?x=1"></div>
<div logouturl="/r/logout-it?x=1"></div>
<div logourl="/r/logo-q?x=1"></div>
<div _logourl="/r/logo2-q?x=1"></div>
<div removeurl="/r/remove-it?x=1"></div>
<div refundurl="/r/refund-it?x=1"></div>
<div buyurl="/r/buy-it?x=1"></div>
<div poweroffurl="/r/poweroff-it?x=1"></div>
<div order-url="/r/order-it?x=1"></div>
<div pay_url="/r/pay-it?x=1"></div>
<div _url="/feed/news.js"></div>
<div requesturl="/r/static.png"></div>
<img logourl="/r/img-q?b=1">
<img requesturl="/r/img-request?b=1" _src="/r/img-lazy?b=1">
<div :src="/r/vue-bind?x=1" @url="/r/at?x=1" v-bind.url="/r/vbind?x=1" [src]="/r/ng?x=1" (url)="/r/ev?x=1" *url="/r/star?x=1"></div>
<div requesturl="{{tpl}}" _src="${id}" aria-url="javascript:void(0)" lazy-src="just text"></div>
<div data-requesturl="/r/dataprefixed?x=1" urlx="/r/urlx?x=1" src2="/r/src2?x=1"></div>
<div onclickurl="/r/onclickurl?x=1" manifesturl_="/r/trailing-underscore?x=1"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("should not have been accepted but was: %s", l)
	}
}

// Same rule as the allow-list: once the suffix is taken off, every word in the name has to be
// recognised, and one unfamiliar word makes the whole thing skipped.
// control: a recognised word (lazy / ajax / search ...) and an empty name (_src) are taken.
func TestCustomURLAttributeNameGate(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		{"ajaxurl", true}, {"ajaxUrl", true}, {"_src", true}, {"_url", true}, {"-src", true}, {"aria-url", true},
		{"lazy-src", true}, {"lazy_src", true}, {"ajax-url", true}, {"search_url", true}, {"ga4-search-url", true},
		{"feedurl", true}, {"newsfeedurl", false}, // what is left after the suffix is taken off is one whole word, and it is taken only if it is in the allow-list: newsfeed is not a word in the list
		{"deleteurl", false}, {"logouturl", false}, {"logourl", false}, {"refundurl", false}, {"buyurl", false},
		{"poweroffurl", false}, {"order-url", false}, {"pay_url", false}, {"unknown-url", false}, {"img_src", false},
		{"data-search-url", false}, {"data-src", false}, {"src", false}, {"href", false}, {"action", false}, {"poster", false},
		{"onload", false}, {"id", false}, {"class", false}, {"style", false}, {"", false},
		// tightened after review: the request stem and a bare url / uri are not taken
		{"requesturl", false}, {"requestUrl", false}, {"request-url", false}, {"request_url", false}, {"url", false}, {"uri", false},
		{"URL", false}, {"Uri", false},
	}
	for _, c := range cases {
		if got := customURLAttr(c.name); got != c.want {
			t.Errorf("customURLAttr(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

// Slots: the custom attributes share the dataURLExtraCap new endpoints with data-*, and there is no new
// per-page cap.
func TestCustomURLAttributeSharesTheExtraCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `<div ajaxurl="/ad/e%s?p=1"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	if n := len(linksOf(t, "https://ex.com/", b.String())); n != dataURLExtraCap {
		t.Errorf("custom attributes for 20 different endpoints should take only %d (shared slots), got %d", dataURLExtraCap, n)
	}

	// 20 instances of the same endpoint (ad slots): counts as only 1 new endpoint
	b.Reset()
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, `<div ajaxurl="/ad/q?slot=%d"></div>`, i)
	}
	b.WriteString("</body></html>")
	if links := linksOf(t, "https://ex.com/", b.String()); len(links) != 1 {
		t.Errorf("20 instances of the same endpoint should take only 1, got %d: %v", len(links), links)
	}
}

// data-* takes the slots first: a custom attribute coming earlier in the document still must not squeeze
// out a data-* URL that used to be booked in (no negative optimisation);
// the custom attributes only top up the slots that are left.
func TestCustomURLAttributeNeverDisplacesDataAttrs(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 20; i++ { // earlier in the document
		fmt.Fprintf(&b, `<div ajaxurl="/ad/c%s?p=1"></div>`, daName(i))
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&b, `<div data-search-url="/dat/d%s?p=1"></div>`, daName(i))
	}
	b.WriteString("</body></html>")
	links := linksOf(t, "https://ex.com/", b.String())
	for i := 0; i < 5; i++ {
		if want := "https://ex.com/dat/d" + daName(i) + "?p=1"; !hasLink(links, want) {
			t.Errorf("data-* URL %s was squeezed out by a custom attribute", want)
		}
	}
	if len(links) != dataURLExtraCap {
		t.Errorf("the total should use exactly the %d slots, got %d", dataURLExtraCap, len(links))
	}

	// 8 data-* use the slots up: not one custom attribute gets in, and the result is exactly the same as
	// when there is no custom attribute
	b.Reset()
	b.WriteString("<html><body>")
	for i := 0; i < dataURLExtraCap; i++ {
		fmt.Fprintf(&b, `<div data-search-url="/dat/e%s?p=1"></div>`, daName(i))
	}
	with := b.String() + `<div ajaxurl="/ad/never?p=1"></div></body></html>`
	without := b.String() + `</body></html>`
	if a, c := linksOf(t, "https://ex.com/", with), linksOf(t, "https://ex.com/", without); strings.Join(a, " ") != strings.Join(c, " ") {
		t.Errorf("when data-* has already used the slots up a custom attribute must not change the result:\nwith: %v\nwithout: %v", a, c)
	}
}

// A custom attribute's value also has to pass the same set of gates as collect (scope, IsDangerous):
// this only verifies that the extraction layer does not bypass existing filters such as inertAssetPath,
// and that a URL already present elsewhere on the page is not registered again.
func TestCustomURLAttributeDedupesAgainstPageLinks(t *testing.T) {
	body := `<html><body><a href="/ads/q?app=1">x</a><div ajaxurl="/ads/q?app=2"></div><div ajaxurl="/ads/other?app=1"></div></body></html>`
	links := linksOf(t, "https://ex.com/", body)
	if len(links) != 2 || !hasLink(links, "https://ex.com/ads/q?app=1") || !hasLink(links, "https://ex.com/ads/other?app=1") {
		t.Errorf("the same endpoint (different parameter value) takes no slot and is not registered again, want /ads/q?app=1 and /ads/other?app=1, got %v", links)
	}
}

// The secondary gate blocks on its own: assuming the primary gate (the allow-list) lets everything
// through, an action / resource name still has to be blocked by skippedDataName.
// The primary gate blocks these anyway (the list does not have these words), so this one only proves
// that the two gates are independent of each other.
func TestCustomURLAttributeSecondGateStandsAlone(t *testing.T) {
	permissive := func(string) bool { return true }
	for _, n := range []string{"deleteurl", "logouturl", "logourl", "remove_url", "log-out-url", "sign_out_url", "cancel-url", "imageurl", "cdn_url"} {
		if customURLAttrWith(n, permissive) {
			t.Errorf("the secondary gate should block %s", n)
		}
	}
	for _, n := range []string{"requesturl", "_src", "aria-url", "foo-url", "unknown_src"} {
		if !customURLAttrWith(n, permissive) {
			t.Errorf("when the primary gate lets it through, %s should pass the secondary gate", n)
		}
	}
}

// The crawl layer: an endpoint inside a custom attribute really is requested (one GET), and where the
// name or the value says action / dangerous not one request is sent.
// The value goes through the same set of gates as collect (config.IsDangerous is not relaxed).
func TestCustomURLAttributeIsFetchedButGuardsHold(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<div ajaxurl="/ads/q?app=1&c=2"></div>
<iframe _src="/lazy/f?x=1"></iframe>
<div ajaxurl="/admin/delete-account?id=1"></div>
<div deleteurl="/safe/looking/path?id=1"></div>
<div refundurl="/safe/refund/path?id=1"></div>
<div _url="/feed/news.js"></div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(paths, " ")
	for _, want := range []string{"/ads/q", "/lazy/f"} {
		if !strings.Contains(got, want) {
			t.Errorf("should request %s, got %s", want, got)
		}
	}
	for _, bad := range []string{"delete", "/safe/", "news.js"} {
		if strings.Contains(got, bad) {
			t.Errorf("must not request a URL containing %q: %s", bad, got)
		}
	}
}

// An extra allowed word (customStemAllow) must not itself be an action / resource word, and must not be
// registered a second time alongside a word in the main allow-list (that would quietly open up the
// data-*-url tier).
func TestCustomStemAllowIsClean(t *testing.T) {
	for w := range customStemAllow {
		if skippedDataName("data-" + w) {
			t.Errorf("extra allowed word %q is blocked by the action / resource word list and should not be let in", w)
		}
		if dataURLNameAllow[w] {
			t.Errorf("extra allowed word %q is already in dataURLNameAllow, no need to repeat it", w)
		}
		// adding a word must not open up the data-*-url tier: data-request-url / data-aria-url are still not taken
		if dataURLExtraAttr("data-" + w + "-url") {
			t.Errorf("data-%s-url should not be taken by the data-* tier", w)
		}
	}
}

// The two places the review proved too wide: the request stem (requesturl / request-url is an action
// endpoint on other sites) and a bare url= / uri= (there is no name to pick).
// The extraction layer takes neither; control: the forms carrying a read-only word (ajaxurl / lazy-src /
// aria-url) and the empty stem with an underscore (_src / _url) are taken.
func TestCustomURLAttributeRequestStemAndBareURLRejected(t *testing.T) {
	body := `<html><body>
<div requesturl="/cart/clear?x=1"></div>
<div request-url="/user/follow/9"></div>
<div request_url="/user/like/9"></div>
<div url="/rpc/restartServer?x=1"></div>
<div uri="/rpc/restartServer2?x=1"></div>
<div URL="/rpc/restartServer3?x=1"></div>
</body></html>`
	for _, l := range linksOf(t, "https://ex.com/", body) {
		t.Errorf("should not have been accepted but was: %s", l)
	}
	ok := linksOf(t, "https://ex.com/", `<html><body><div ajaxurl="/ok/a?x=1"></div><div lazy-src="/ok/b?x=1"></div><div _src="/ok/c?x=1"></div></body></html>`)
	for _, want := range []string{"https://ex.com/ok/a?x=1", "https://ex.com/ok/b?x=1", "https://ex.com/ok/c?x=1"} {
		if !hasLink(ok, want) {
			t.Errorf("control: the legitimate form %s should be taken, Links=%v", want, ok)
		}
	}
}

// The crawl layer: the three forms that were taken away send not one request (the likes of GET
// /cart/clear).
func TestCustomURLAttributeRequestStemSendsNoRequest(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>
<div requesturl="/cart/clear?x=1"></div>
<div request-url="/user/follow/9"></div>
<div url="/rpc/restartServer?x=1"></div>
<div ajaxurl="/ok/ajax?x=1"></div>
</body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/"}, nil)
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(paths, " ")
	for _, bad := range []string{"/cart/clear", "/user/follow", "/rpc/restartServer"} {
		if strings.Contains(got, bad) {
			t.Errorf("must not request %s: %s", bad, got)
		}
	}
	if !strings.Contains(got, "/ok/ajax") {
		t.Errorf("control: ajaxurl should be requested as usual, got %s", got)
	}
}
