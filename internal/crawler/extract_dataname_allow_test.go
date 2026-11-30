package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The name gate of the name-suffix source (data-*-url / -uri / -endpoint / -api / -href) is changed to
// an "allowlist".
//
// It used to be a blacklist: only a name holding delete/logout or a word from routeVerbTokens was
// blocked. A blacklist can never be finished --
// the review (round three) used eight names, data-poweroff-url, data-halt-url, data-refund-url,
// data-rollback-url, data-migrate-url, data-drain-url, data-format-url and data-rebuild-url, to prove
// it: before the change (BEFORE) not a single GET was sent to these, after the change (BASE) all eight
// were sent; and of the 152 "action-like" names, 88 were let through all the same (deploy, trigger,
// reindex, transfer, withdraw, charge, evict, suspend, unlock, revert ...).
// The scanner only reads, never writes; the name is the page's own statement of "what this is", and
// anything it cannot recognise is never GET at all.
//
// The rule: after stripping the data- prefix and the URL-type suffix off the name, split it on - and _
// into words, and accept it only if **every word** is in dataURLNameAllow; one unrecognised word skips
// the whole thing. The old destructive/action/asset-type check (skippedDataName) is kept as the second
// gate.
// It applies only to the new name-suffix source -- those nine exact names (data-url, data-href ...)
// were accepted before the change and are unaffected.

// s5dNames holds the eight names from the review's S5d fixture.
var s5dNames = []string{"poweroff", "halt", "refund", "rollback", "migrate", "drain", "format", "rebuild"}

// probe152 holds the 152 "action-like" names used for the review's probing (copied verbatim from
// zzb_names_test.go).
var probe152 = strings.Fields(`reboot shutdown restart stop start restore backup install upgrade publish approve reject checkout pay buy order confirm submit send save follow like vote subscribe toggle
	ban cancel clear deactivate delete disable kill logout purge remove reset revoke signout unfollow
	poweroff halt suspend resume pause rollback revert deploy trigger rebuild reindex migrate flush archive lock unlock rename move clone duplicate refund charge redeem claim apply enroll register signup signin login verify
	accept decline invite resend retry mark-read markasread empty-trash restart-server shutdown-now factory-reset wipe-data uninstall-app format sync-now refresh open view details detail search source autocomplete suggest results list items fetch load more next prev page filter sort export import download
	upload run execute exec update create add edit new insert modify change assign unassign attach detach grant deny allow block unblock mute report flag hide show expand collapse copy paste transfer withdraw topup drain evict restart-worker reload rotate regenerate renew extend terminate stop-instance start-instance`)

// probeReadOnly holds the ones among the 152 names whose "name itself means read-only / navigation" and
// which the allowlist lets through on purpose.
// All the rest (state-changing verbs, plus the ones of uncertain meaning such as
// open/show/expand/collapse/refresh/reload/sort/export/download) should not be let through at all.
var probeReadOnly = map[string]bool{
	"autocomplete": true, "detail": true, "details": true, "fetch": true, "filter": true,
	"items": true, "list": true, "load": true, "more": true, "next": true, "page": true,
	"prev": true, "results": true, "search": true, "source": true, "suggest": true, "view": true,
}

var addrSuffixes = []string{"url", "uri", "endpoint", "api", "href"}

func TestDataNameProbeHas152Words(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range probe152 {
		seen[w] = true
	}
	if len(probe152) != 152 || len(seen) != 152 {
		t.Fatalf("the review's probe set should be 152 names all different from each other, got %d (%d after dedupe)", len(probe152), len(seen))
	}
	for w := range probeReadOnly {
		if !seen[w] {
			t.Errorf("%q from probeReadOnly is not among the 152 names", w)
		}
	}
}

// S5d: eight state-changing names, five URL suffixes, not one should be accepted -- Extract yields not
// a single link.
func TestDataAttrAllowlistBlocksS5dNames(t *testing.T) {
	for _, w := range s5dNames {
		for _, sfx := range addrSuffixes {
			name := "data-" + w + "-" + sfx
			if dataURLExtraAttr(name) {
				t.Errorf("the name %s says an action, it is not in the allowlist, it should not be accepted", name)
			}
			body := fmt.Sprintf(`<html><body><button %s="/host/%s?x=1"></button></body></html>`, name, w)
			if links := linksOf(t, "https://a.com/", body); len(links) != 0 {
				t.Errorf("%s: no link at all should be accepted, got %v", name, links)
			}
		}
	}
}

// The 152 probe names: only the 17 in probeReadOnly (read-only / navigation meaning) are let through,
// and not one of the other 135 is.
// An action word behind a legitimate prefix (data-search-<action>-url) or in front of it
// (data-<action>-search-url) is blocked just the same: the allowlist means "every word must be
// recognised", and one unrecognised action word is enough to skip the whole thing.
func TestDataAttrAllowlistOn152ActionNames(t *testing.T) {
	var leaked, wronglyBlocked []string
	for _, w := range probe152 {
		name := "data-" + w + "-url"
		got := dataURLExtraAttr(name)
		if got && !probeReadOnly[w] {
			leaked = append(leaked, w)
		}
		if !got && probeReadOnly[w] {
			wronglyBlocked = append(wronglyBlocked, w)
		}
		if !probeReadOnly[w] {
			for _, n := range []string{"data-search-" + w + "-url", "data-" + w + "-search-url", "data-" + w + "-api", "data-" + w + "-endpoint"} {
				if dataURLExtraAttr(n) {
					leaked = append(leaked, n)
				}
			}
		}
	}
	sort.Strings(leaked)
	if len(leaked) != 0 {
		t.Errorf("state-changing / unclear names were let through (%d of them): %s", len(leaked), strings.Join(leaked, " "))
	}
	if len(wronglyBlocked) != 0 {
		t.Errorf("read-only / navigation names were blocked by mistake (control): %s", strings.Join(wronglyBlocked, " "))
	}
}

// control: not one of the names the change is meant to accept may be lost -- those in the existing
// tests and those seen on real pages (gov.uk, a certain retail site, a portal).
func TestDataAttrAllowlistKeepsRealAndDocumentedNames(t *testing.T) {
	names := []string{
		// real pages of gov.uk / a certain retail site
		"data-source-url", "data-ga4-search-url", "data-cmp-config-cart-url", "data-cmp-config-mini-cart-url",
		// a portal's real page (besides the tracking-attribute duplicates there are genuinely new URLs, see portalFresh)
		"data-nlog-target-url", "data-ie-url", "data-band-url", "data-blog-url", "data-cafe-url", "data-calendar-url",
		"data-memo-url", "data-facebook-url", "data-twitter-url", "data-sdk-url",
		// names from the existing tests
		"data-search-url", "data-autocomplete-url", "data-ajax-url", "data-api-url", "data-load-url",
		"data-uri", "data-api", "data-nav-href", "data-suggest-url", "data-results-url", "data-list-url",
		"data-remote-url", "data-item-url", "data-Search-Suggest-URL",
		// common read-only API spellings
		"data-search-suggestions-url", "data-detail-url", "data-more-url", "data-next-url", "data-prev-url",
		"data-filter-url", "data-feed-url", "data-json-url", "data-config-url", "data-content-url",
		"data-related-url", "data-recommended-url", "data-comments-url", "data-reviews-url", "data-product-url",
		"data-category-url", "data-article-url", "data-news-url", "data-api-v2-url", "data-fetch-endpoint",
		"data-search_suggest-url", "data-page-href",
	}
	for _, n := range names {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s is a read-only / navigation name, the allowlist should not block it", n)
		}
	}
}

// Safe default: an unrecognised word always skips the whole thing (even when every other word is
// recognised); one unfamiliar word on its own, or a spelling variant, is not let through.
func TestDataAttrUnknownTokenIsSkipped(t *testing.T) {
	for _, n := range []string{
		"data-frobnicate-url", "data-search-frobnicate-url", "data-frobnicate-search-url",
		"data-x-url", "data-a-url", "data-real-url", "data-t-url",
		"data-searchx-url", "data-usersearch-url", // the glued-together spelling is not recognised
		"data-poweroff_search-url", "data-search_poweroff-url", // an underscore splits words too, and each word is judged
		"data-search--poweroff-url",
	} {
		if dataURLExtraAttr(n) {
			t.Errorf("%s holds an unrecognised word, it should be skipped (safe default)", n)
		}
	}
}

// The internal consistency of the allowlist itself: a word in it must not also be a word in any of the
// "action/destructive/asset-type" tables, nor may it be matched by config.IsDangerous -- the list holds
// only read-only nouns and modifiers, and this is a mechanical check, not one that relies on human eyes.
func TestDataNameAllowlistIsClean(t *testing.T) {
	cfg := config.Default()
	if len(dataURLNameAllow) < 40 {
		t.Fatalf("the allowlist has only %d words, far too few, has something been deleted by mistake", len(dataURLNameAllow))
	}
	var toks []string
	for tok := range dataURLNameAllow {
		toks = append(toks, tok)
	}
	sort.Strings(toks)
	for _, tok := range toks {
		if tok != strings.ToLower(tok) || strings.ContainsAny(tok, "-_ ") || tok == "" {
			t.Errorf("a word in the allowlist must be a lowercase single word: %q", tok)
		}
		if skippedNameWord(tok) {
			t.Errorf("%q in the allowlist is also in the action/destructive/asset-type tables", tok)
		}
		if cfg.IsDangerous("/x/"+tok) || cfg.IsDangerous("/"+tok+"/1") {
			t.Errorf("%q in the allowlist is matched by config.IsDangerous", tok)
		}
		for _, bad := range []string{"delet", "remov", "logout", "logoff", "signout", "destroy", "purg"} {
			if strings.Contains(tok, bad) {
				t.Errorf("%q in the allowlist holds the destructive stem %s", tok, bad)
			}
		}
	}
	// What must be there: the read-only words the review suggested, plus the words inside the names seen
	// on real pages (gov.uk / a certain retail site / a portal).
	for _, want := range []string{
		"search", "source", "src", "autocomplete", "suggest", "suggestion", "suggestions", "list", "results", "result",
		"detail", "details", "view", "load", "fetch", "more", "items", "item", "filter", "page", "content", "data",
		"json", "config", "ajax", "remote", "api", "endpoint", "feed", "stream", "next", "prev", "related",
		"recommend", "recommended", "category", "product", "article", "news", "comments", "reviews",
		"cmp", "ga4", "cart", "mini", "nlog", "ie", "sdk", "target", "blog", "cafe", "band", "calendar", "memo",
		"facebook", "twitter", "url", "uri", "href",
	} {
		if !dataURLNameAllow[want] {
			t.Errorf("the read-only word %q is missing from the allowlist", want)
		}
	}
	// What must not be there: words in noun form that are nonetheless often action endpoints (place an
	// order / check out / post / sort and save / log in / share ...).
	// One appearance of these in a name is enough to skip the whole thing.
	for _, bad := range []string{
		"order", "checkout", "payment", "pay", "post", "comment", "review", "sort", "store", "reload", "refresh",
		"share", "login", "signin", "signup", "register", "session", "token", "log", "track", "beacon",
		"account", "message", "mail", "email", "settings", "upload", "download", "export", "import",
		"open", "show", "hide", "toggle", "open", "close", "complete", "new", "action", "do",
	} {
		if dataURLNameAllow[bad] {
			t.Errorf("%q should not be in the allowlist (noun/verb form, but often an endpoint with side effects)", bad)
		}
	}
}

// Version tokens (v1/v2/v10) are a common API path modifier and are recognised; any other spelling with
// digits is not.
func TestDataAttrVersionTokens(t *testing.T) {
	for _, n := range []string{"data-api-v1-url", "data-v2-search-url", "data-search-v10-endpoint"} {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s holds only version tokens and read-only words, it should be accepted", n)
		}
	}
	for _, n := range []string{"data-api-v-url", "data-api-v1234-url", "data-api-2-url", "data-api-va1-url"} {
		if dataURLExtraAttr(n) {
			t.Errorf("the version-token spelling of %s is not well formed, it should not be accepted", n)
		}
	}
}

// Word separation and case: an underscore splits words too and case is ignored; a bare data-uri /
// data-api (with no name part) is accepted as before.
func TestDataAttrTokenSplittingAndBareNames(t *testing.T) {
	for _, n := range []string{"data-SEARCH-Suggest-URL", "data-search_suggest-url", "data-uri", "data-api", "data-URI"} {
		if !dataURLExtraAttr(n) {
			t.Errorf("%s should be accepted", n)
		}
	}
	// the nine exact old names are not governed by this rule (dataURLExtraAttr returns false for them
	// anyway, they take the old path)
	for _, n := range []string{"data-url", "data-href", "data-src", "data-link", "data-target-url", "data-action", "data-endpoint", "data-path", "data-route"} {
		if dataURLExtraAttr(n) {
			t.Errorf("%s is an old exact name, it should not take the name-suffix source", n)
		}
	}
}

// The action-flavoured ones among the nine old exact names (data-action, data-route ...) were accepted
// before the change, and the value is taken without looking at the name:
// the allowlist must not touch them -- otherwise coverage shrinks.
func TestLegacyExactNamesUntouchedByAllowlist(t *testing.T) {
	body := `<html><body>
<div data-action="/l/act-poweroff" data-route="/l/route-halt" data-target-url="/l/target-refund"
 data-path="/l/path-migrate" data-link="/l/link-drain" data-endpoint="/l/endpoint-format"></div>
<img data-src="/l/img-src-rebuild?id=1" data-url="/l/img-url-rollback?id=1">
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/l/act-poweroff", "https://a.com/l/route-halt", "https://a.com/l/target-refund",
		"https://a.com/l/path-migrate", "https://a.com/l/link-drain", "https://a.com/l/endpoint-format",
		"https://a.com/l/img-src-rebuild?id=1", "https://a.com/l/img-url-rollback?id=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("the old exact name %s was accepted before the change and must not be lost: %v", want, links)
		}
	}
}

// The media-tag exclusion stands as before: even a correct name is not accepted (data-*-url there is
// basically an asset).
func TestAllowlistedNameOnMediaTagStillExcluded(t *testing.T) {
	body := `<html><body>
<img data-search-url="/m/img-search?q=1" data-source-url="/m/img-source?q=1">
<video data-load-url="/m/video-load?q=1"></video>
<div data-search-url="/m/div-search?q=1"></div>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 1 || links[0] != "https://a.com/m/div-search?q=1" {
		t.Errorf("a name-suffix source on a media tag should not be accepted, only the one on the div should be left, got %v", links)
	}
}

// The per-page addition cap and the dedupe stand as before (the values are pinned separately by
// TestDataURLExtraCapsArePinned): with the names made entirely of allowlist words, however many
// duplicates come first they do not squeeze out the real endpoint, and beyond the cap only the first
// dataURLExtraCap are accepted.
func TestAllowlistKeepsCapAndDedupe(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<html><body><a href="/dup-one">d</a>`)
	for i := 0; i < 3; i++ {
		fmt.Fprintf(&b, `<div data-feed-url="/dup-one"></div>`)
	}
	for i := 0; i < dataURLExtraCap*3; i++ {
		fmt.Fprintf(&b, `<div data-items-url="/cap/n%s"></div>`, daName(i))
	}
	b.WriteString(`</body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 1+dataURLExtraCap {
		t.Fatalf("1 a link plus %d extra URLs, got %d: %v", dataURLExtraCap, len(links), links)
	}
	if links[0] != "https://a.com/dup-one" {
		t.Errorf("the order of the original links has changed: %v", links[:2])
	}
}

// ---------- end-to-end ----------

// Run the crawler for real (S5d): the page carries eight endpoints with state-changing names and a few
// endpoints with read-only names; not a single request may be sent to the former, while the latter are
// crawled as usual and their parameters registered as injection points as usual.
func TestCrawlerNeverRequestsActionNamedDataEndpoints(t *testing.T) {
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
<button data-poweroff-url="/host/poweroff"></button>
<button data-halt-url="/host/halt"></button>
<button data-refund-url="/pay/refund/9"></button>
<button data-rollback-url="/deploy/rollback"></button>
<button data-migrate-url="/db/migrate"></button>
<button data-drain-url="/node/drain"></button>
<button data-format-url="/disk/format"></button>
<button data-rebuild-url="/idx/rebuild"></button>
<button data-deploy-url="/ci/deploy" data-trigger-url="/ci/trigger" data-reindex-url="/idx/reindex"
 data-transfer-url="/pay/transfer" data-withdraw-url="/pay/withdraw" data-charge-url="/pay/charge"
 data-evict-url="/node/evict" data-suspend-url="/vm/suspend" data-unlock-url="/acct/unlock" data-revert-url="/doc/revert"></button>
<input data-search-url="/s/an-search?q_an=1" name="q">
<div data-source-url="/api/an-source.json?term_an=1"></div>
<div data-autocomplete-url="/s/an-auto?ac_an=1"></div>
<div data-cmp-config-cart-url="/s/an-cart?cart_an=1"></div>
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
		"/host/poweroff", "/host/halt", "/pay/refund/9", "/deploy/rollback", "/db/migrate", "/node/drain",
		"/disk/format", "/idx/rebuild", "/ci/deploy", "/ci/trigger", "/idx/reindex", "/pay/transfer",
		"/pay/withdraw", "/pay/charge", "/node/evict", "/vm/suspend", "/acct/unlock", "/doc/revert",
	} {
		if hit(p) {
			t.Errorf("the endpoint %s, whose name says an action, should not be requested, matched: %v", p, hits)
		}
	}
	for _, p := range []string{"/s/an-search", "/api/an-source.json", "/s/an-auto", "/s/an-cart"} {
		if !hit(p) {
			t.Errorf("the endpoint %s with a read-only name is lost, matched: %v", p, hits)
		}
	}
	got := map[string]bool{}
	for _, pt := range c.Points() {
		if pt.Location == "query" {
			got[pt.Name] = true
		}
	}
	for _, name := range []string{"q_an", "term_an", "ac_an", "cart_an"} {
		if !got[name] {
			t.Errorf("the parameter %s was not registered as an injection point", name)
		}
	}
}
