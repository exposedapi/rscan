package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// The name-suffix rule (data-*-url) opened up any prefix at all, which brings three follow-up problems:
//
//  1. The name itself says "log out / delete", yet the value holds no destructive keyword
//     (data-logoff-url=/Account/LogOff, data-remove-url=/cart/lines/7). config.IsDangerous only looks
//     at the value, so it cannot stop them, and the crawler goes and GETs an endpoint the page itself
//     marked as destructive. One more gate is needed on the name, and it has to come before the slot
//     is counted.
//  2. Attributes whose name says "image/avatar/thumbnail/logo/cdn" still come in on non-media tags and
//     eat up the slots in document order, so the data-search-url further down cannot squeeze in.
//  3. As soon as a genuinely new candidate appears on the page, the dedupe has to compute an endpoint
//     signature for every single link on the page, which doubles the instantaneous allocation on a page
//     with over a hundred thousand links.

// data-*-url with a destructive word in the name: not one should be accepted (one word per page, so
// the slots do not mask each other).
func TestDataAttrDestructiveNamesAreNotAdmitted(t *testing.T) {
	names := []string{
		// the six real-world spellings the review gave
		"data-logoff-url", "data-logout-url", "data-unsubscribe-url",
		"data-remove-url", "data-delete-url", "data-revoke-url",
		// the remaining words
		"data-signout-url", "data-destroy-url", "data-drop-url", "data-purge-url",
		"data-deactivate-url", "data-cancel-url", "data-reset-url", "data-clear-url",
		"data-exit-url", "data-disable-url", "data-ban-url", "data-terminate-url",
		"data-uninstall-url", "data-unlink-url", "data-erase-url", "data-wipe-url", "data-kill-url",
		// the spelling split by a separator gets the same treatment as the glued-together one
		"data-log-out-url", "data-sign-out-url", "data-sign_out-url", "data-log-off-url",
		// the word in the middle of the name, underscore-separated, another URL-type suffix, common variants
		"data-user-delete-url", "data-delete_item-url", "data-x-remove-endpoint", "data-x-cancel-api",
		"data-x-revoke-href", "data-x-logout-uri", "data-item-deleted-url", "data-removal-url",
		"data-cancellation-url", "data-Log-Out-URL",
	}
	for _, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/x-target?p=1"></div></body></html>`, n)
		if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
			t.Errorf("the name of %s itself says it is a destructive action, it should not be accepted, got %v", n, links)
		}
	}
}

// control: not one ordinary read-only name may be lost (all the change blocks is the kind with a
// destructive word in the name).
//
// Round four of the change: the main gate of the name gate went from a blacklist to an allowlist
// (dataURLNameAllow, see extract_dataname_allow_test.go). The batch of names in this test that
// "contain the letters ban/drop/kill/reset/clear/exit but are not that word" (data-banner-url,
// data-dropdown-url, data-login-url ...) have words that are not in the allowlist themselves, so the
// main gate no longer lets them through -- never going to GET a name it cannot recognise is deliberate.
// What they were originally there to prove ("the secondary gate skippedDataName does not hit good words
// by mistake") is now verified directly against the secondary gate by
// TestDataAttrBlacklistBeltDoesNotMisfire.
func TestDataAttrLegitNamesStillAdmitted(t *testing.T) {
	names := []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-cmp-config-cart-url",
		"data-ga4-search-url", "data-ajax-url", "data-api-url", "data-load-url", "data-remote-endpoint",
		"data-uri", "data-api", "data-nav-href", "data-remote-url",
	}
	for i, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/%s?p=1"></div></body></html>`, n, daName(i))
		want := "https://a.com/e/" + daName(i) + "?p=1"
		if links := linksOf(t, "https://a.com/", body); len(links) != 1 || links[0] != want {
			t.Errorf("%s should still be accepted as %s, got %v", n, want, links)
		}
	}
}

// The precision of the secondary gate (the blacklist skippedDataName) itself: a name that merely
// "contains" the letters ban/drop/kill/reset/clear/exit/log/sign/remo but is not that word is not
// blocked by mistake (whole-word match, short words are not substring-matched).
// These names are not accepted at the main gate (the allowlist) because their words are unknown, but
// the secondary gate should not treat them as destructive -- when banner, dropdown and the like are
// added to the allowlist later, the secondary gate must not become a stumbling block.
func TestDataAttrBlacklistBeltDoesNotMisfire(t *testing.T) {
	for _, n := range []string{
		"data-banner-url", "data-urban-url", "data-dropdown-url", "data-skill-url",
		"data-presets-url", "data-nuclear-url", "data-address-url", "data-classic-url",
		"data-login-url", "data-signin-url", "data-remote-url", "data-delegate-url", "data-sign-in-url",
		"data-emptystate-help-url", "data-news-url", "data-search-url",
	} {
		if skippedDataName(n) {
			t.Errorf("the secondary gate took the ordinary name %s for destructive/asset-type", n)
		}
	}
}

// The secondary gate really is a second gate: even if the main gate (the allowlist) gets it wrong and
// lets an action word in, the secondary gate can still stop it.
// Here dataURLExtraAttrWith is given a fake main gate that "lets everything through", and names with a
// destructive word / action word / asset-type word still cannot be accepted.
func TestDataAttrBlacklistBeltStillBlocksWhenAllowlistIsWrong(t *testing.T) {
	openGate := func(string) bool { return true }
	bad := []string{"logout", "logoff", "delete", "remove", "cancel", "reset", "clear", "reboot", "restart",
		"shutdown", "install", "publish", "approve", "checkout", "follow", "like", "vote", "subscribe",
		"image", "avatar", "cdn", "thumbnail", "logo"}
	for _, w := range bad {
		if dataURLExtraAttrWith("data-"+w+"-url", openGate) {
			t.Errorf("when the main gate wrongly lets %s through, the secondary gate should still block data-%s-url", w, w)
		}
	}
	// control: a good name the secondary gate recognises is accepted as usual when the fake main gate
	// lets it through (proving the above is not caused by a problem in the fake main gate itself)
	for _, n := range []string{"data-search-url", "data-source-url", "data-frobnicate-url"} {
		if !dataURLExtraAttrWith(n, openGate) {
			t.Errorf("the secondary gate should not block %s", n)
		}
	}
}

// The name gate comes before the slot is counted: however many destructively named attributes come
// first (even more than the candidate-collection cap), the real endpoint further down still gets in.
func TestDataAttrDestructiveNamesDoNotUseCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < 300; i++ { // more than the candidate-collection cap of 256
		fmt.Fprintf(&b, `<div data-logoff-url="/Account/Off%s"></div>`, daName(i))
	}
	b.WriteString(`<div data-feed-endpoint="/api/only-here.json"></div></body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 1 || links[0] != "https://a.com/api/only-here.json" {
		t.Errorf("a destructively named attribute should take neither a slot nor a candidate-collection place, want only the real endpoint left, got %d: %v", len(links), links)
	}
}

// Slots eaten up by asset-type names: eight media-flavoured names sit before data-search-url; the real
// endpoint must not be squeezed out, and not one media URL is accepted either.
func TestDataAttrAssetishNamesDoNotCrowdOutEndpoints(t *testing.T) {
	body := `<html><body>
<div data-image-url="/media/1" data-avatar-url="/a/2x" data-thumbnail-url="/t/3x" data-poster-url="/p/4x"
 data-bg-url="/b/5x" data-logo-url="/l/6x" data-video-url="/v/7x" data-cdn-url="/c/8x"></div>
<form><input data-search-url="/api/search?q=1" name="q"></form>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 1 || links[0] != "https://a.com/api/search?q=1" {
		t.Errorf("the eight asset-type names should be neither accepted nor allowed to squeeze out data-search-url, got %v", links)
	}
}

// Asset-type words (including plurals and common spellings): not accepted even on their own.
func TestDataAttrAssetishNamesAreNotAdmitted(t *testing.T) {
	names := []string{
		"data-image-url", "data-images-url", "data-img-url", "data-thumb-url", "data-thumbnail-url",
		"data-avatar-url", "data-poster-url", "data-logo-url", "data-icon-url", "data-icons-url",
		"data-photo-url", "data-picture-url", "data-pic-url", "data-video-url", "data-audio-url",
		"data-font-url", "data-css-url", "data-style-url", "data-background-url", "data-back-ground-url",
		"data-bg-url", "data-cdn-url", "data-user-avatar-url", "data-hero_image-url", "data-x-image-endpoint",
	}
	for _, n := range names {
		body := fmt.Sprintf(`<html><body><div %s="/e/x-target?p=1"></div></body></html>`, n)
		if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
			t.Errorf("%s is an asset-type name, it should not be accepted, got %v", n, links)
		}
	}
}

// The names in the exact whitelist (data-url, data-href ...) are neutral names and the name gate must
// not touch them: the original behaviour is unchanged item for item, they are still recorded on the
// spot and not bound by the slots.
func TestDataAttrExactWhitelistNotTouchedByNameGuard(t *testing.T) {
	body := `<html><body>
<div data-url="/w/a?q=1" data-href="/w/b?q=1" data-src="/w/c?q=1" data-link="/w/d?q=1"
 data-target-url="/w/e?q=1" data-action="/w/f?q=1" data-endpoint="/w/g?q=1" data-path="/w/h?q=1" data-route="/w/i?q=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 9 {
		t.Errorf("the nine names of the exact whitelist should be accepted verbatim, got %d: %v", len(links), links)
	}
}

// <picture> carrying its own data-*: the old names (data-src, data-url) are accepted as before, the
// name-suffix source (data-search-url) is not.
// (Take picture out of mediaTag and this one fails.)
func TestPictureElementDataAttrsAreSkipped(t *testing.T) {
	body := `<html><body>
<picture data-src="/p/pic-src?id=1" data-url="/p/pic-url?id=1" data-search-url="/p/pic-x?id=1"><img src="/p/fallback.png"></picture>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		if strings.Contains(l, "pic-x") {
			t.Errorf("a name-suffix source on picture should not be accepted: %s", l)
		}
	}
	for _, want := range []string{"https://a.com/p/pic-src?id=1", "https://a.com/p/pic-url?id=1"} {
		if !hasLink(links, want) {
			t.Errorf("the old name %s on picture was accepted before the change and must not be lost: %v", want, links)
		}
	}
}

// The values of the two caps are pinned: changing the constant means changing this test along with it,
// so think it through first.
// (The original boundary test scaled with the constant, so it passed whatever the constant was changed to.)
func TestDataURLExtraCapsArePinned(t *testing.T) {
	if dataURLExtraCap != 8 {
		t.Errorf("dataURLExtraCap is %d, want 8 -- changing it means a few more or fewer requests per page, change it together with the measured rationale in the comment", dataURLExtraCap)
	}
	if dataURLExtraScanCap != 256 {
		t.Errorf("dataURLExtraScanCap is %d, want 256 -- changing it means the memory cap for collecting candidates has changed", dataURLExtraScanCap)
	}
}

// The candidate-collection cap is verified against the literal number (it does not scale with the
// constant): when the first 255 candidates are all duplicates of something already found elsewhere, the
// real endpoint in position 256 gets in; one more duplicate and it goes past the cap and is dropped.
func TestDataAttrExtraScanCapLiteralBoundary(t *testing.T) {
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
	if !hasLink(linksOf(t, "https://a.com/", page(255)), real) {
		t.Errorf("the 256th candidate should still be able to get in")
	}
	if hasLink(linksOf(t, "https://a.com/", page(256)), real) {
		t.Errorf("the 257th candidate is already past the candidate-collection cap of 256 and should not get in")
	}
}

// One page carrying destructive names, asset-type names and real endpoints all at once: run the real
// crawler end-to-end, not a single request may be sent to a destructive endpoint, the ordinary
// endpoints are crawled as usual and the parameters registered as usual.
func TestCrawlerNeverRequestsSelfDeclaredDestructiveEndpoints(t *testing.T) {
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
<div data-logoff-url="/Account/LogOff" data-logout-url="/account/end" data-unsubscribe-url="/n/xyz"
 data-remove-url="/cart/lines/7" data-delete-url="/items/5" data-revoke-url="/tokens/1"></div>
<div data-image-url="/media/1" data-avatar-url="/a/2x" data-thumbnail-url="/t/3x" data-poster-url="/p/4x"
 data-bg-url="/b/5x" data-logo-url="/l/6x" data-video-url="/v/7x" data-cdn-url="/c/8x"></div>
<input data-search-url="/s/gd-search?q_gd=1" name="q">
<div data-source-url="/api/gd-source.json?term_gd=1"></div>
<div data-autocomplete-url="/s/gd-auto?ac_gd=1"></div>
<div data-cmp-config-cart-url="/s/gd-cart?cart_gd=1"></div>
<div data-ga4-search-url="/s/gd-ga4?ga_gd=1"></div>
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
	for _, p := range []string{
		"/Account/LogOff", "/account/end", "/n/xyz", "/cart/lines/7", "/items/5", "/tokens/1",
		"/media/1", "/a/2x", "/t/3x", "/p/4x", "/b/5x", "/l/6x", "/v/7x", "/c/8x",
	} {
		if hit(p) {
			t.Errorf("the endpoint %s, whose name marks it destructive/asset itself, should not be requested, matched: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/gd-search", "/api/gd-source.json", "/s/gd-auto", "/s/gd-cart", "/s/gd-ga4"} {
		if !hit(p) {
			t.Errorf("the endpoint %s with an ordinary name is lost, matched: %v", p, hits)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_gd", "term_gd", "ac_gd", "cart_gd", "ga_gd"} {
		if !got[name] {
			t.Errorf("the parameter %s was not registered as an injection point", name)
		}
	}
}

// ---------- the cost cap of the dedupe ----------

// bigLinkPage builds a page with n <a> elements, optionally carrying one genuinely new data-*-url
// candidate.
func bigLinkPage(n int, withNovel bool) []byte {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<a href="/p/%d/x?q=%d&r=1">t</a>`, i, i)
	}
	if withNovel {
		b.WriteString(`<div data-api-url="/api/novel?z=1"></div>`)
	}
	b.WriteString("</body></html>")
	return []byte(b.String())
}

// extractAlloc returns the cumulative allocated bytes for parsing one page, taking the smallest of
// several runs to squash the background noise.
func extractAlloc(t *testing.T, body []byte) uint64 {
	t.Helper()
	base, err := url.Parse("https://a.com/")
	if err != nil {
		t.Fatal(err)
	}
	best := ^uint64(0)
	for i := 0; i < 3; i++ {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		info := Extract(base, body)
		runtime.ReadMemStats(&m1)
		runtime.KeepAlive(info)
		if d := m1.TotalAlloc - m0.TotalAlloc; d < best {
			best = d
		}
	}
	return best
}

// On a page with over a hundred thousand links, one genuinely new data-*-url candidate appearing must
// not double Extract's instantaneous allocation: the number of links the dedupe takes for the
// comparison needs a cap.
// Measured (120,000 <a>, 4.6 MB): 134 MB without a candidate, 248 MB with one new candidate -- the
// extra is all the cost of computing an endpoint signature for every link (two URL parses plus sorting
// the parameter names).
func TestDataAttrExtraDedupeCostIsBounded(t *testing.T) {
	const links = 40000
	plain := extractAlloc(t, bigLinkPage(links, false))
	novel := extractAlloc(t, bigLinkPage(links, true))
	var extra uint64
	if novel > plain {
		extra = novel - plain
	}
	// Without a cap, 40,000 links cost ~37 MB extra; with the cap only the links inside the window get a
	// signature, which stays within a dozen-odd MB.
	const budget = 12 << 20
	if extra > budget {
		t.Errorf("the new candidate made a page of %d links allocate %.1f MB more (%.1f MB without a candidate, %.1f MB with one), over the budget of %d MB -- the endpoint-signature dedupe has no cap",
			links, float64(extra)/1e6, float64(plain)/1e6, float64(novel)/1e6, budget>>20)
	}
}

// control: a portal-style page (116 data-nlog-target-url tracking attributes, 40 data-ie-url, of which
// 100 tracking attributes hang on the <a> itself, the vast majority being duplicates of the <a href>,
// with only a few pointing at genuinely new content pages; 162 candidates in total, within the
// candidate-collection cap).
// Once the name gate and the window are added, what is new is still exactly those few genuinely new
// URLs (measured: the portal home page added 6), and not one extra duplicate is accepted.
func TestDataAttrNaverLikePageAddsOnlyGenuinelyNew(t *testing.T) {
	// when withAttrs=false, the tracking attributes are swapped for names that will not be recognised,
	// giving the "without these attributes" baseline
	build := func(withAttrs bool) string {
		attr := "data-nlog-target-url"
		ieAttr := "data-ie-url"
		if !withAttrs {
			attr, ieAttr = "data-nlog-x", "data-ie-x"
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 300; i++ {
			if i < 100 { // the first 100 <a> carry the tracking attribute themselves
				fmt.Fprintf(&b, `<a href="/post/%s?from=nlog" %s="/post/%s?from=nlog">t</a>`, daName(i), attr, daName(i))
			} else {
				fmt.Fprintf(&b, `<a href="/post/%s?from=nlog">t</a>`, daName(i))
			}
		}
		for i := 0; i < 16; i++ { // the remaining 16 tracking attributes hang on a div of their own
			fmt.Fprintf(&b, `<div %s="/post/%s?from=nlog"></div>`, attr, daName(100+i))
		}
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, `<span %s="/post/%s?from=nlog"></span>`, ieAttr, daName(i))
		}
		for _, f := range portalFresh {
			fmt.Fprintf(&b, `<div %s="%s?from=nlog"></div>`, attr, f)
		}
		b.WriteString("</body></html>")
		return b.String()
	}
	base := linksOf(t, "https://a.com/", build(false))
	got := linksOf(t, "https://a.com/", build(true))
	if added := len(got) - len(base); added != len(portalFresh) || added > 6 {
		t.Errorf("only %d genuinely new URLs should be added, got %d added", len(portalFresh), added)
	}
	for _, f := range portalFresh {
		if !hasLink(got, "https://a.com"+f+"?from=nlog") {
			t.Errorf("the genuinely new content page %s is lost", f)
		}
	}
}

// portalFresh holds the few endpoints on a portal-style page that are mentioned nowhere else on the
// page (5 content pages plus 1 band).
var portalFresh = []string{"/chzzk/live", "/tv/clip", "/m/blog", "/cafe/feed", "/news/rank", "/band/home"}

// The ones that slipped through the name gate (turned up during the review): a logout glued inside a
// word, plus quit/trash/empty/unfollow/discard/abort.
// Meanwhile good words such as dropdown, banner and skill must never be hit by mistake -- short words
// are not substring-matched.
func TestDataAttrNameGuardCatchesGluedAndSynonymNames(t *testing.T) {
	for _, name := range []string{
		"data-userlogout-url", "data-forcesignout-url", "data-dologoff-url",
		"data-quit-url", "data-trash-url", "data-empty-url", "data-unfollow-url",
		"data-discard-url", "data-abort-url",
	} {
		if dataURLExtraAttr(name) {
			t.Errorf("%s says a destructive action, it should not be taken for a crawlable URL", name)
		}
	}
	// the secondary gate does not hit good words by mistake (dropdown/banner/skill are good words, short
	// words are not substring-matched); the search/autocomplete that the main gate (the allowlist)
	// recognises are accepted as usual.
	// (Round four: dropdown/banner/skill/emptystate are not in the allowlist, so the main gate does not
	// accept them, which is why the secondary gate is verified directly here.)
	for _, name := range []string{"data-dropdown-url", "data-banner-url", "data-skill-url", "data-emptystate-help-url"} {
		if skippedDataName(name) {
			t.Errorf("%s is an ordinary name, the secondary gate should not hit it by mistake", name)
		}
	}
	for _, name := range []string{"data-search-url", "data-autocomplete-url"} {
		if !dataURLExtraAttr(name) {
			t.Errorf("%s is an ordinary name, it should not be hit by mistake", name)
		}
	}
}

// The name gate sits after the suffix check: a data-* attribute that is not a URL suffix (data-id,
// data-testid ...) should not pay any allocation for it.
func TestDataAttrPlainNamesCostNoAllocations(t *testing.T) {
	names := []string{"data-id", "data-index", "data-testid", "data-toggle", "data-target", "data-value"}
	allocs := testing.AllocsPerRun(200, func() {
		for _, n := range names {
			if dataURLExtraAttr(n) {
				t.Fatalf("%s should not be taken for a URL", n)
			}
		}
	})
	if allocs > float64(len(names)) { // the lowercase conversion may allocate once each, but the slice allocation of the name gate should not appear
		t.Errorf("an ordinary data-* attribute allocates %.1f times per check, the name gate should not be running on them", allocs)
	}
}

// The name gate for data-*-url must use the same verb table as the value route: the data-reboot-url,
// data-shutdown-url, data-restore-url, data-restart-url, data-stop-url and data-install-url constructed
// during the review were none of them crawled before the change, whereas config.IsDangerous has only a
// dozen or so keywords and lets them through when the value does not hold one.
func TestDataAttrNameGuardSharesTheRouteVerbTable(t *testing.T) {
	for _, name := range []string{
		"data-reboot-url", "data-shutdown-url", "data-restore-url", "data-restart-url",
		"data-stop-url", "data-install-url", "data-upgrade-url", "data-publish-url",
		"data-approve-url", "data-reject-url", "data-checkout-url", "data-pay-url", "data-buy-url",
		"data-order-url", "data-confirm-url", "data-submit-url", "data-send-url", "data-save-url",
		"data-follow-url", "data-like-url", "data-vote-url", "data-subscribe-url", "data-toggle-url",
		"data-do_backup-url", "data-cancelOrder-url",
	} {
		if dataURLExtraAttr(name) {
			t.Errorf("the name %s says an action, it should not be taken for a crawlable URL", name)
		}
	}
	// control: ordinary data-endpoint names are unaffected
	for _, name := range []string{
		"data-search-url", "data-source-url", "data-autocomplete-url", "data-suggest-url",
		"data-cmp-config-cart-url", "data-ga4-search-url", "data-results-url", "data-list-url",
	} {
		if !dataURLExtraAttr(name) {
			t.Errorf("%s is an ordinary data-endpoint name, it should not be hit by mistake", name)
		}
	}
}
