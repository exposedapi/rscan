package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The two filters that value routing (the second gate in crawlgate.go) applies to the "value"
// itself, plus the strictness of the state cap.
//
// Value routing expands the X in ?page=X into the endpoint signature so that every handler name
// gets a page of its own fetched. It should only let through values of the "handler name" kind:
//   - pagination written as letter prefix + digits (p2, page-2, tab2, pg3) is data, not a
//     handler, so it is folded as it was;
//   - values carrying a verb that means a state change (cancel, disable, ban ...) are not let out.
//     config.IsDangerous knows only one keyword table, a verb that is not in the table will not
//     be stopped by it, and since the scanner only reads and never writes, it must not
//     systematically expand values of this kind one by one and go and visit them.

// rcCountFetched counts the requests the site received whose request URI contains sub.
func rcCountFetched(hl *rcHits, sub string) int {
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, sub) {
			n++
		}
	}
	return n
}

// Pagination written as letter prefix + digits (p2, page-2, tab2 ...) and words of the
// "next page" kind are all pagination, not handlers.
//
// Before the fix: ?page=p2 ... p40 is not a number / hex / UUID / random string, so it was
// taken for a route and expanded, and every (path, parameter name) went from the original
// 3 pages up to 8 + 3 = 11 pages, eating the crawl and request budget for nothing (the
// baseline is 3).
func TestWordPaginationStaysFolded(t *testing.T) {
	gens := map[string]func(i int) string{
		"p<N>":      func(i int) string { return fmt.Sprintf("p%d", i) },
		"page-<N>":  func(i int) string { return fmt.Sprintf("page-%d", i) },
		"page_<N>":  func(i int) string { return fmt.Sprintf("page_%d", i) },
		"tab<N>":    func(i int) string { return fmt.Sprintf("tab%d", i) },
		"pg<N>":     func(i int) string { return fmt.Sprintf("pg%d", i) },
		"P<N>":      func(i int) string { return fmt.Sprintf("P%d", i) },
		"PAGE-<N>":  func(i int) string { return fmt.Sprintf("PAGE-%d", i) },
		"Page<N>":   func(i int) string { return fmt.Sprintf("Page%d", i) },
		"sixltr<N>": func(i int) string { return fmt.Sprintf("abcdef%d", i) }, // six letters is the prefix length cap
	}
	for name, gen := range gens {
		t.Run(name, func(t *testing.T) {
			var vals []string
			for i := 2; i <= 40; i++ {
				vals = append(vals, gen(i))
			}
			hl := &rcHits{}
			srv := rcRoutedSite(t, "page", vals, hl)
			c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
			if got := rcCountFetched(hl, "page="); got > maxPagesPerEndpoint {
				t.Errorf("pagination %s should still fold into %d pages (baseline), got %d fetched", name, maxPagesPerEndpoint, got)
			}
			if got := c.RouteCollapsed(); got != 0 {
				t.Errorf("pagination takes no part in value routing, no fold should be recorded, got %d", got)
			}
		})
	}

	t.Run("words", func(t *testing.T) {
		vals := []string{"next", "prev", "previous", "last", "first", "more", "older", "newer", "Next", "NEWER", "Previous"}
		hl := &rcHits{}
		srv := rcRoutedSite(t, "page", vals, hl)
		c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
		if got := rcCountFetched(hl, "page="); got > maxPagesPerEndpoint {
			t.Errorf("words of the 'next page' kind should fold into %d pages, got %d fetched", maxPagesPerEndpoint, got)
		}
		if got := c.RouteCollapsed(); got != 0 {
			t.Errorf("words of this kind take no part in value routing, no fold should be recorded, got %d", got)
		}
	})
}

// control: with pagination values mixed in among handler names, the handlers are still let out
// one by one (what value routing is there to deliver has not been lost).
func TestRoutesStillExpandAlongsidePagination(t *testing.T) {
	handlers := []string{"home", "about", "contact", "products", "news", "faq", "team", "jobs"}
	vals := append([]string{}, "p2", "p3", "page-4", "next", "tab5")
	vals = append(vals, handlers...)
	hl := &rcHits{}
	srv := rcRoutedSite(t, "page", vals, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	for _, h := range handlers {
		if !hl.has("/index.php?page=" + h) {
			t.Errorf("handler ?page=%s should have been fetched (pagination values take no route slot), got requests %v", h, hl.all())
		}
	}
	if got := rcFormPoints(c); got < len(handlers) {
		t.Errorf("the forms of all eight handlers should be found, got %d", got)
	}
}

// Values carrying a state-change verb take no part in value routing: the value is cut into words
// on [-_./] and on camel case, and if any one word is a verb it is not let through.
// Whole-word matching, not substring -- newsletter, payment, orders, runtime and the like are
// unaffected.
func TestRouteValueOKDeniesVerbTokens(t *testing.T) {
	verbs := []string{
		"ban", "disable", "enable", "cancel", "revoke", "clear", "empty", "terminate", "uninstall", "install",
		"restart", "reboot", "shutdown", "stop", "start", "kill", "reset", "flush", "purge", "drop", "delete",
		"remove", "logout", "logoff", "signout", "unsubscribe", "approve", "reject", "publish", "unpublish",
		"activate", "deactivate", "backup", "restore", "import", "export", "sync", "run", "execute", "exec",
		"send", "pay", "buy", "order", "checkout", "confirm", "submit", "upgrade", "update", "save", "create",
		"add", "edit", "new",
	}
	var bad []string // gathered into a single error, instead of flooding the screen
	for _, v := range verbs {
		for _, val := range []string{v, strings.ToUpper(v), v + "_user", "user-" + v, "admin/" + v, "x." + v + ".y", v + "_all_now"} {
			if routeValueOK(val) {
				bad = append(bad, val)
			}
		}
	}
	for _, val := range []string{"cancel_order", "clear_cache", "disable_user", "ban_user", "revoke_token", "empty_cart", "cancelOrder", "clearCache", "DisableUser"} {
		if routeValueOK(val) {
			bad = append(bad, val)
		}
	}
	if len(bad) > 0 {
		t.Errorf("these values contain a state-change verb word, they should not count as route values: %v", bad)
	}
	// control: a value that contains a verb as a substring but is not a verb as a whole word is still a handler name
	for _, val := range []string{
		"home", "about", "contact", "products", "news", "newsletter", "payment", "orders", "runtime", "address",
		"sender", "editor", "created", "starter", "bandwidth", "index", "Index", "User", "Article", "Cart", "Member",
		"Login", "com_content", "site/index", "admin.php", "about-us", "user/list/all", "NewsList", "AddressBook",
	} {
		if !routeValueOK(val) {
			t.Errorf("%q contains no verb word, it should still count as a route value", val)
		}
	}
}

// Letter prefix + digits, and words of the "next page" kind, are pagination and do not count as
// route values; a long prefix or an all-letter word is unaffected.
func TestRouteValueOKDeniesWordPagination(t *testing.T) {
	no := []string{
		"p2", "P2", "p40", "pg3", "tab2", "page-2", "page_4", "page10", "PAGE-2", "Page_12", "a1", "abcdef7",
		"next", "prev", "previous", "last", "first", "more", "older", "newer", "NEXT", "Previous", "Older",
	}
	for _, v := range no {
		if routeValueOK(v) {
			t.Errorf("%q is pagination, it should not count as a route value", v)
		}
	}
	yes := []string{"page", "pages", "tab", "nextpage", "lastly", "moreinfo", "com_content", "h", "about", "abcdefg7", "index2x"}
	for _, v := range yes {
		if !routeValueOK(v) {
			t.Errorf("%q is not pagination, it should still count as a route value", v)
		}
	}
}

// rcVerbDangerous holds the values that the config.IsDangerous keyword table can stop (a
// control: not one of them is fetched even before the fix).
var rcVerbDangerous = []string{"logout", "Delete", "site/logout", "remove_all", "exit", "drop_table", "purge", "reset-password", "deactivate", "unsubscribe", "signout", "destroy"}

// rcVerbLike holds the values that are not in the keyword table but do carry a state-change verb.
var rcVerbLike = []string{"cancel_order", "clear_cache", "disable_user", "ban_user", "revoke_token", "empty_cart", "terminate", "uninstall"}

// Values that carry a state-change verb which IsDangerous does not list: the number fetched must
// not be larger than the baseline.
//
// In the baseline all the values of one (path, parameter name) share three slots; once value
// routing takes each handler name out and counts it on its own, those three slots must no longer
// be left to verb-like values for nothing -- before the fix each of these eight values had a
// signature of its own (8 of them), while the baseline on this site is 2 (the home on the entry
// page took one slot).
// Layouts: verb first / last / in the middle, and none of them is more than the baseline.
func TestVerbLikeRouteValuesFetchedNoMoreThanBase(t *testing.T) {
	layouts := []struct {
		name string
		vals []string
		// how many verb-like values the baseline fetches in this layout: however many of the three slots the earlier values take, only the rest go to the verb-like ones.
		baseVerb int
	}{
		{"home first", append(append([]string{"home"}, rcVerbDangerous...), rcVerbLike...), 2},
		{"verb first", append(append([]string{}, rcVerbLike...), "home", "about", "contact"), 3},
		{"three handlers fill it up", append(append([]string{"home", "about", "contact", "products"}, rcVerbDangerous...), rcVerbLike...), 0},
	}
	for _, param := range []string{"mod", "page", "r", "c", "view"} {
		for _, lay := range layouts {
			t.Run(param+"/"+lay.name, func(t *testing.T) {
				hl := &rcHits{}
				srv := rcRoutedSite(t, param, lay.vals, hl)
				_ = rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
				nVerb := 0
				for _, h := range hl.all() {
					low := strings.ToLower(h)
					for _, d := range rcVerbDangerous {
						if strings.Contains(low, strings.ToLower(d)) {
							t.Errorf("a destructive value was fetched: %s", h)
						}
					}
					for _, v := range rcVerbLike {
						if strings.Contains(h, v) {
							nVerb++
						}
					}
				}
				if nVerb > lay.baseVerb {
					t.Errorf("%d verb-like values were fetched, the baseline is %d: it must not be larger than the baseline", nVerb, lay.baseVerb)
				}
			})
		}
	}
}

// control: values with no verb word in them are still let out one by one (a substring that looks
// like a verb while the whole word is not one must not be caught by mistake); verb-like values
// mixed in among them make no difference to them either.
func TestRoutesWithoutVerbsStillExpandNextToVerbs(t *testing.T) {
	handlers := []string{"home", "newsletter", "payment", "orders", "sender", "runtime", "address", "contact_us"}
	vals := append(append([]string{}, rcVerbLike...), handlers...)
	hl := &rcHits{}
	srv := rcRoutedSite(t, "mod", vals, hl)
	c := rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	for _, h := range handlers {
		if !hl.has("/index.php?mod=" + h) {
			t.Errorf("handler ?mod=%s should have been fetched, got requests %v", h, hl.all())
		}
	}
	if got := rcFormPoints(c); got < len(handlers) {
		t.Errorf("the forms of all eight handlers should be found, got %d", got)
	}
}

// The cap on route value keys is strict: when one URL carries several route parameter names, it
// must not cross the cap in one go just because "none of them was full at check time".
//
// Before the fix: with three route parameter names per path, once the key count reached 19999
// all three keys of that one URL passed the check, and after the commit len(routeVals) = 20001,
// which is (the number of route parameter names per URL - 1) more than routeMaxKeys.
func TestRouteValsCapIsStrict(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	// three route parameter names per path (page/view/mod): each URL creates 3 new keys, so 6667 URLs should reach the cap
	n := routeMaxKeys/3 + 200
	var found []string
	for i := 0; i < n; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/p%d/x?page=home&view=grid&mod=forum", i))
	}
	c.collect(found)
	if got := len(c.routeVals); got > routeMaxKeys {
		t.Errorf("%d route value keys, over the cap %d (the cap must be strict)", got, routeMaxKeys)
	}
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Errorf("the cap should be filled exactly (this batch of URLs is far more than %d keys), got %d", routeMaxKeys, got)
	}
	if got := len(c.routeCombos); got > routeMaxKeys {
		t.Errorf("%d route combination keys, over the cap %d", got, routeMaxKeys)
	}
}

// control: once the cap is full, the keys that already exist still expand (only no new key is created).
func TestRouteValsAtCapStillExpandKnownKeys(t *testing.T) {
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	var found []string
	for i := 0; i < routeMaxKeys+10; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/q%d?page=home", i))
	}
	c.collect(found)
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Fatalf("precondition: the cap should be filled exactly, got %d", got)
	}
	// q0 already has the page key: the second value still gets a signature of its own
	next := c.collect([]string{"http://a.example.com/q0?page=about", "http://a.example.com/q0?page=news"})
	if len(next) != 2 {
		t.Errorf("a key that already exists should still expand its values once the cap is full, let through %d/2: %v", len(next), next)
	}
	if got := len(c.routeVals); got != routeMaxKeys {
		t.Errorf("appending a value to an existing key should not create a new key, got %d", got)
	}
}

// One route parameter value on a URL is normal while another carries a verb: the whole URL folds
// under its original signature, and the fact that each value of the normal parameter gets a
// signature of its own must not drag the verb-carrying values out expanded with it (mod five
// values × view two verb values = ten URLs).
// In the baseline they share the three slots of one and the same signature, so three are fetched.
func TestVerbLikeValueBesideRoutedParamStaysFolded(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		if r.URL.Path == "/index.php" {
			for _, m := range []string{"home", "about", "contact", "products", "news"} {
				for _, v := range []string{"cancel_x", "ban_y"} {
					fmt.Fprintf(&b, `<a href="/index.php?mod=%s&view=%s">x</a>`, m, v)
				}
			}
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	_ = rcCrawl(t, []string{srv.URL + "/index.php"}, nil)
	if got := rcCountFetched(hl, "view="); got > maxPagesPerEndpoint {
		t.Errorf("a URL with a verb-carrying value should fold under its original signature, at most %d fetched (baseline), got %d", maxPagesPerEndpoint, got)
	}
}

// The comment says word matching produces no allocation (the words live in a fixed-size buffer on
// the stack): every route parameter of every URL has to go through it, so it must not produce any
// extra garbage.
func TestHasVerbTokenDoesNotAllocate(t *testing.T) {
	for _, v := range []string{"home", "com_content", "site/index", "CancelOrder", "user-disable", "a_very_long_token_that_overflows_the_buffer_x"} {
		if n := testing.AllocsPerRun(50, func() { hasVerbToken(v) }); n != 0 {
			t.Errorf("hasVerbToken(%q) allocates %v times per run, should be 0", v, n)
		}
	}
}
