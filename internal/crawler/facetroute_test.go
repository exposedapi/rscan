package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// Site-level tests for faceted navigation and value routing: stand up a real site, run a real crawl,
// and look at which pages were actually fetched.
// The unit tests for the internal functions are in crawlgate_test.go.

// ---------------------------------------------------------------- faceted navigation

var rcFacetNames = []string{"color", "size", "brand", "material", "price", "sort", "rating", "shipping"}

// rcFacetSite stands up a faceted-navigation site: /shop carries k filter conditions, each with three
// values, and every page offers the links for "one more filter condition" -- every subset of the
// parameter names is a new endpoint signature.
func rcFacetSite(t *testing.T, k int, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		var b strings.Builder
		b.WriteString("<html><body>")
		for _, f := range rcFacetNames[:k] {
			if q.Get(f) != "" {
				continue
			}
			for _, v := range []string{"a", "b", "c"} {
				nq := url.Values{}
				for kk, vv := range q {
					nq[kk] = vv
				}
				nq.Set(f, v)
				fmt.Fprintf(&b, `<a href="/shop?%s">%s=%s</a>`, nq.Encode(), f, v)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Once there are many filter conditions, the number of pages crawled must not follow 2^k; and not one
// injection point may be lost.
//
// Measured before the change (three values per filter condition): k=4 fetched 43 pages, k=6 fetched
// 124 pages, k=8 fetched 277 pages, while they were all one and the same template, with only k+2
// injection points.
func TestFacetExplosionIsBoundedAndPointsUnchanged(t *testing.T) {
	enableFacetGate(t)
	for _, k := range []int{4, 6, 8} {
		t.Run(fmt.Sprintf("k=%d", k), func(t *testing.T) {
			hl := &rcHits{}
			srv := rcFacetSite(t, k, hl)
			c := rcCrawl(t, []string{srv.URL + "/shop"}, nil)

			if got := len(c.Pages()); got > 40 {
				t.Errorf("k=%d fetched %d pages, cap 40 (before the change k=8 was 277)", k, got)
			}
			// injection points: one query parameter point per filter condition, plus the two on the path segments -- unrelated to whether those combination pages are fetched
			want := []string{"GET /shop path:append", "GET /shop path:seg0"}
			for _, n := range rcFacetNames[:k] {
				want = append(want, "GET /shop query:"+n)
			}
			sort.Strings(want)
			if got := rcPointKeys(c, srv.URL); !rcSameStrings(got, want) {
				t.Errorf("the injection points must be exactly identical to those with no gate:\n  want %v\n  got  %v", want, got)
			}
			// not one page on which a single filter condition appears on its own (k conditions × three values) may go unfetched:
			// each of them carries only one parameter name, falls under "at most three per signature", and is unaffected by the facet gate
			for _, f := range rcFacetNames[:k] {
				for _, v := range []string{"a", "b", "c"} {
					if !hl.has("/shop?" + f + "=" + v) {
						t.Errorf("the single-filter-condition page /shop?%s=%s was not fetched", f, v)
					}
				}
			}
			if k == 8 && c.FacetSkipped() == 0 {
				t.Error("at k=8 the gate must have blocked combination pages, and counted them")
			}
		})
	}
}

// control: a site where only one particular parameter combination links to a given handler; the
// handler is still fetched (it goes through the shared extra slots).
//
// The home page offers four single-parameter entries and six two-parameter combinations, and each
// combination page links one handler of its own.
// The combination pages are all "a new combination of known parameter names" and get into the queue
// entirely on the extra slots -- six combinations use up exactly six slots.
// The seventh combination (three parameters) comes later in the order and there is no slot left: it is
// blocked and counted, while the parameters on it are registered as injection points as before.
func TestFacetCombinationStillReachable(t *testing.T) {
	enableFacetGate(t)
	names := []string{"a", "b", "c", "d"}
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/":
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, n := range names {
				fmt.Fprintf(&b, `<a href="/list?%s=1">%s</a>`, n, n)
			}
			for i := 0; i < len(names); i++ {
				for j := i + 1; j < len(names); j++ {
					fmt.Fprintf(&b, `<a href="/list?%s=1&%s=1">%s%s</a>`, names[i], names[j], names[i], names[j])
				}
			}
			b.WriteString(`<a href="/list?a=1&b=1&c=1">abc</a></body></html>`)
			fmt.Fprint(w, b.String())
		case r.URL.Path == "/list" && len(q) >= 2:
			// combination page: links to a handler of its own, named after the parameter names
			var keys []string
			for k := range q {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintf(w, `<html><body><a href="/handler/%s">h</a></body></html>`, strings.Join(keys, ""))
		default:
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)
	c := rcCrawl(t, []string{srv.URL + "/"}, nil)

	for _, h := range []string{"ab", "ac", "ad", "bc", "bd", "cd"} {
		if !hl.has("/handler/" + h) {
			t.Errorf("handler /handler/%s can only be reached from a combination page, yet it was not fetched (the extra slots should be enough)", h)
		}
	}
	if hl.has("/handler/abc") {
		t.Error("the seventh combination should have been blocked by the gate (all 6 extra slots used up)")
	}
	if got := c.FacetSkipped(); got != 1 {
		t.Errorf("should block only 1 combination page, got %d", got)
	}
	// the blocked URL was registered all the same: every query parameter name the home page offers has an injection point
	keys := strings.Join(rcPointKeys(c, srv.URL), "\n")
	for _, n := range names {
		if !strings.Contains(keys, "GET /list query:"+n) {
			t.Errorf("parameter %s was not registered as an injection point", n)
		}
	}
}

// ---------------------------------------------------------------- value routing

// rcRoutedSite stands up a value-routed site: in index.php?<param>=<value>, the value decides which
// handler is taken.
// Each handler page carries a POST form of its own (action /submit_<value>, field f_<value>), visible
// only if ?<param>=<value> was really fetched -- use it to count "how many handlers were let out".
func rcRoutedSite(t *testing.T, param string, values []string, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/index.php" {
			cur := r.URL.Query().Get(param)
			for _, v := range values {
				fmt.Fprintf(&b, `<a href="/index.php?%s=%s">%s</a>`, param, v, v)
			}
			if cur != "" {
				fmt.Fprintf(&b, `<form method="post" action="/submit_%s"><input name="f_%s" value="x"></form>`, cur, cur)
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	return srv
}

var rcRouteValues = []string{"home", "about", "contact", "products", "news", "faq", "team", "jobs", "blog", "press", "legal", "search"}

func rcFormPoints(c *Crawler) int {
	n := 0
	for _, k := range rcPointKeys(c, "") {
		if strings.Contains(k, "/submit_") {
			n++
		}
	}
	return n
}

// View-selection parameters: a site where the value decides the handler must no longer be folded into
// three pages.
//
// Of the 12 handlers, before the change only 3 were fetched (the endpoint signature looks only at the
// parameter names, so ?page=home and ?page=about are one and the same signature), and not one of the
// forms in the other 9 handlers was visible. Now each value becomes a part of the signature in its
// own right, with at most eight values per (path, parameter name); values beyond that fall back to the
// original signature and share the original three slots -- so at most 8 + 3 = 11 are fetched, and the
// one left behind is counted into RouteCollapsed.
func TestValueRoutedHandlersAreCrawled(t *testing.T) {
	for _, param := range []string{"page", "mod", "r", "view", "tab", "module", "route", "section", "controller", "option", "c", "m"} {
		t.Run(param, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcRoutedSite(t, param, rcRouteValues, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

			fetched := 0
			for _, h := range hl.all() {
				if strings.Contains(h, param+"=") {
					fetched++
				}
			}
			want := routeValueCap + maxPagesPerEndpoint
			if fetched != want {
				t.Errorf("of the 12 handlers behind ?%s= there should be %d fetched (eight values + three fallbacks), got %d", param, want, fetched)
			}
			if got := rcFormPoints(c); got != want {
				t.Errorf("there should be %d forms found in the handler pages, got %d (before the change it was 3)", want, got)
			}
			if got := c.RouteCollapsed(); got != len(rcRouteValues)-want {
				t.Errorf("there should be %d value pages counted as left behind by folding, got %d", len(rcRouteValues)-want, got)
			}
		})
	}
}

// control: action parameters (action, act, do, op, cmd, task, method, func, fn, step) stay folded.
//
// The scanner only reads, it never writes. The different values of this kind of parameter often
// correspond to handlers with side effects, such as delete, submit or next step, and expanding them
// into individual pages to fetch amounts to clicking them systematically. This must hold both before
// and after the change.
func TestActionVerbParamsStayFolded(t *testing.T) {
	for _, param := range []string{"action", "act", "do", "op", "cmd", "task", "method", "func", "fn", "step"} {
		t.Run(param, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcRoutedSite(t, param, rcRouteValues, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

			fetched := 0
			for _, h := range hl.all() {
				if strings.Contains(h, param+"=") {
					fetched++
				}
			}
			if fetched != maxPagesPerEndpoint {
				t.Errorf("?%s= should still fold into %d pages, got %d fetched", param, maxPagesPerEndpoint, fetched)
			}
			if got := rcFormPoints(c); got != maxPagesPerEndpoint {
				t.Errorf("there should be only %d form points, got %d", maxPagesPerEndpoint, got)
			}
			if got := c.RouteCollapsed(); got != 0 {
				t.Errorf("action parameters do not take part in value routing, so no fold should be counted, got %d", got)
			}
		})
	}
}

// control: pagination (?page=2 ... ?page=40) folds just as before, with not one extra page fetched.
func TestPaginationStaysFolded(t *testing.T) {
	var values []string
	for i := 2; i <= 40; i++ {
		values = append(values, fmt.Sprint(i))
	}
	// hex strings, UUIDs and random tokens are likewise data, not routing
	values = append(values, "deadbeef01", "123e4567-e89b-12d3-a456-426614174000", "aB3dE5gH7jK9mN")
	hl := &rcHits{}
	srv := rcRoutedSite(t, "page", values, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)

	fetched := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "page=") {
			fetched++
		}
	}
	if fetched != maxPagesPerEndpoint {
		t.Errorf("pagination should still fold into %d pages, got %d fetched", maxPagesPerEndpoint, fetched)
	}
	if got := c.RouteCollapsed(); got != 0 {
		t.Errorf("digits/hex/UUID/random strings do not take part in value routing, so no fold should be counted, got %d", got)
	}
}

// ThinkPHP-style ?m=Home&c=<controller>&a=index: the three parameter names are always the same, and
// the controller value decides the handler.
// Of the 12 controllers, before the change only 3 were fetched; now each value of c becomes a part of
// the signature in its own right.
// (a is an action-class name and does not take part; nor does the facet gate treat this kind of
// "all routing parameters" URL as a filter combination to be limited.)
func TestThinkPHPStyleRoutesAreCrawled(t *testing.T) {
	// no words carrying a state-changing verb, such as Order or Pay, go into the controller names: under routeVerbTokens they are not expanded (routevalue_test.go tests that).
	ctrls := []string{"Index", "User", "Article", "Product", "Goods", "Cart", "Wallet", "Member", "News", "Search", "Login", "Admin"}
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := r.URL.Query()
		var b strings.Builder
		b.WriteString("<html><body>")
		for _, ct := range ctrls {
			fmt.Fprintf(&b, `<a href="/index.php?m=Home&c=%s&a=index">%s</a>`, ct, ct)
		}
		if cur := q.Get("c"); cur != "" {
			fmt.Fprintf(&b, `<form method="post" action="/submit_%s"><input name="f_%s"></form>`, cur, cur)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	c := rcCrawl(t, []string{srv.URL + "/index.php?m=Home&c=Index&a=index"}, nil)

	want := routeValueCap + maxPagesPerEndpoint
	if got := rcFormPoints(c); got < want {
		t.Errorf("the 12 controllers should yield the forms of at least %d handlers (4 before the change), got %d", want, got)
	}
	if got := c.FacetSkipped(); got != 0 {
		t.Errorf("a URL that is all routing parameters should not be blocked by the facet gate, got %d blocked", got)
	}
}
