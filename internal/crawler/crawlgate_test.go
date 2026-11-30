package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// Unit tests for the two signature gates in crawlgate.go: feed collect directly and count exactly
// how many were admitted and how many were blocked.
// The site-level tests (a real crawl) are in facetroute_test.go.

// enableFacetGate turns the facet gate on for one test (it is off by default, see facetGateEnabled).
func enableFacetGate(t *testing.T) {
	t.Helper()
	old := facetGateEnabled
	facetGateEnabled = true
	t.Cleanup(func() { facetGateEnabled = old })
}

// The facet gate is off by default: on a constructed site it loses pages, while the gain is only
// efficiency, with no evidence from a real site.
// While it is off, any combination of parameter names is queued for the crawl as before (governed
// only by the old rule "at most three per signature").
func TestFacetGateIsOffByDefault(t *testing.T) {
	if facetGateEnabled {
		t.Fatal("the facet gate should be off by default: review proved it loses pages, and the gain has no evidence from a real site")
	}
	c := gateCrawler(t)
	c.facet = map[string]*facetState{}
	for i := 0; i < 50; i++ {
		g := newQueryGate(fmt.Sprintf("https://a.example.com/list?a=%d&b=1&c=2", i))
		if g == nil {
			t.Fatal("test precondition not met: it should be able to split out a query gate")
		}
		if !c.facetAdmit(g) {
			t.Fatalf("the gate is off, combination %d should not have been blocked", i)
		}
	}
	if len(c.facet) != 0 {
		t.Errorf("with the gate off no state should be recorded, got %d paths recorded", len(c.facet))
	}
}

func TestRouteValueOK(t *testing.T) {
	yes := []string{"home", "about", "com_content", "site/index", "Index", "admin.php", "about-us", "user/list/all"}
	no := []string{
		"", "2", "40", "007",
		"deadbeef01", "ABCDEF0123456789", // hexadecimal
		"123e4567-e89b-12d3-a456-426614174000", // UUID
		"aB3dE5gH7jK9mN", "Xk29Pq83LmZ4",       // random tokens
		"user/123",                              // contains a numeric segment: data
		strings.Repeat("a", routeValueMaxLen+1), // too long: not a handler name
		// wrong shape: a redirect URL, path traversal, an encoded string, a space in it, a separator in the wrong place, not starting with a letter
		"http://fcba.fue.edu.eg", "http:", "../../etc/passwd", "..", "a..b", "/leading", "trailing/", "trailing.",
		"a b", "%2e%2e", "a%2fb", "-x", "_x", "2fa", "中文", "a?b=c", "a;b",
		"a1", "p2", "page-2", "next", "cancel_order", // paging and verb-bearing values have their own test (routevalue_test.go)
	}
	for _, v := range yes {
		if !routeValueOK(v) {
			t.Errorf("%q should count as a route value", v)
		}
	}
	for _, v := range no {
		if routeValueOK(v) {
			t.Errorf("%q should not count as a route value", v)
		}
	}
}

// Only view-selection names take part; action names (which trigger handlers that have side
// effects) never take part.
func TestQueryGateRoutesOnlyViewNames(t *testing.T) {
	g := newQueryGate("http://a.example.com/index.php?page=home&Mod=forum&q=x&r=2&tab=&view=grid")
	if g == nil {
		t.Fatal("a URL with a query string should split into a result")
	}
	var routes []string
	for _, r := range g.routes {
		routes = append(routes, r.name+"="+r.value)
	}
	// names are case-insensitive; r=2 is a number (paging/ID) and tab= is an empty value, neither counts; q is not a view-selection name
	if got, want := strings.Join(routes, ","), "mod=forum,page=home,view=grid"; got != want {
		t.Errorf("route values = %q, want %q", got, want)
	}
	if got, want := strings.Join(g.names, ","), "q,r,tab"; got != want {
		t.Errorf("the names taking part in the facet decision = %q, want %q", got, want)
	}

	for _, verb := range []string{"action", "act", "do", "op", "cmd", "task", "method", "func", "fn", "step", "a", "ACTION"} {
		g := newQueryGate("http://a.example.com/x.php?" + verb + "=submit")
		if g == nil || len(g.routes) != 0 {
			t.Errorf("action parameter %s should not take part in value routing: %+v", verb, g)
		}
	}
	for _, raw := range []string{"http://a.example.com/x", "http://a.example.com/x?", "%zz://bad"} {
		if newQueryGate(raw) != nil {
			t.Errorf("%q has no usable query string and should return nil (not one step further)", raw)
		}
	}
}

// On each (path, parameter name) at most eight distinct values each become part of a signature;
// values beyond that fall back to the original signature and share those three slots, and only
// once the slots are gone too are they dropped and counted.
func TestCollectRouteValueCapPerPathAndName(t *testing.T) {
	c := rcBare(t)
	var found []string
	for i := 0; i < 20; i++ {
		found = append(found, "http://a.example.com/index.php?page="+rcAlpha(i))
	}
	next := c.collect(found)
	if want := routeValueCap + maxPagesPerEndpoint; len(next) != want {
		t.Errorf("20 values should admit %d (eight values + three fallbacks), got %d", want, len(next))
	}
	if want := 20 - (routeValueCap + maxPagesPerEndpoint); c.RouteCollapsed() != want {
		t.Errorf("the dropped ones should be counted as %d, got %d", want, c.RouteCollapsed())
	}
	// the first eight values (in order of appearance) are each admitted on their own
	for i := 0; i < routeValueCap; i++ {
		if next[i] != "http://a.example.com/index.php?page="+rcAlpha(i) {
			t.Errorf("admitted item %d should be %s, got %s", i, rcAlpha(i), next[i])
		}
	}

	// another path and another parameter name each have their own eight slots, neither takes from the other
	more := c.collect([]string{
		"http://a.example.com/other.php?page=" + rcAlpha(0),
		"http://a.example.com/index.php?view=" + rcAlpha(0),
		"http://a.example.com/index.php?tab=" + rcAlpha(0),
	})
	if len(more) != 3 {
		t.Errorf("a different path or a different parameter name should each have independent slots, admitted %d/3: %v", len(more), more)
	}
}

// Value combinations across several route parameters have a cap too: eight values on a single
// parameter cannot hold back the Cartesian product.
//
// Three route parameters with five values each (all within the single-parameter cap) are 125
// combinations -- that is the same explosion as faceted navigation.
// Only routeComboCap combinations are admitted as signatures of their own, the rest fall back to
// the original signature and share those three slots.
func TestCollectRouteComboCap(t *testing.T) {
	c := rcBare(t)
	vals := []string{"a", "b", "c", "d", "e"}
	var found []string
	for _, p := range vals {
		for _, v := range vals {
			for _, tb := range vals {
				found = append(found, fmt.Sprintf("http://a.example.com/x.php?page=p%s&view=v%s&tab=t%s", p, v, tb))
			}
		}
	}
	next := c.collect(found)
	want := routeComboCap + maxPagesPerEndpoint
	if len(next) != want {
		t.Errorf("125 combinations should admit %d (%d combinations one each + three fallbacks), got %d", want, routeComboCap, len(next))
	}
	if got := c.RouteCollapsed(); got != len(found)-want {
		t.Errorf("the dropped ones should be counted as %d, got %d", len(found)-want, got)
	}
	// the common case of one value per parameter with several parameters pairing up (module × controller, twelve of them) is within the cap, all admitted
	c2 := rcBare(t)
	var pair []string
	for _, m := range []string{"Home", "Admin"} {
		for _, ct := range []string{"Index", "User", "Product", "Cart", "Member", "News"} {
			pair = append(pair, fmt.Sprintf("http://a.example.com/index.php?m=%s&c=%s&a=index", m, ct))
		}
	}
	if next := c2.collect(pair); len(next) != len(pair) {
		t.Errorf("module × controller = %d combinations is within the cap, all should be admitted, got %d", len(pair), len(next))
	}
	if c2.RouteCollapsed() != 0 {
		t.Errorf("no fold should be recorded: %d", c2.RouteCollapsed())
	}
}

// control: for URLs with no route parameters, the behaviour is exactly as before -- at most three
// per signature.
func TestCollectPlainSignatureCapUnchanged(t *testing.T) {
	c := rcBare(t)
	var found []string
	for i := 0; i < 10; i++ {
		found = append(found, fmt.Sprintf("http://a.example.com/item.php?id=%d", i))
	}
	found = append(found, "http://a.example.com/plain")
	next := c.collect(found)
	if want := maxPagesPerEndpoint + 1; len(next) != want {
		t.Errorf("at most %d per signature + one URL with no parameters, got %d admitted", maxPagesPerEndpoint, len(next))
	}
	if c.RouteCollapsed() != 0 || c.FacetSkipped() != 0 {
		t.Errorf("no route/facet scenario, nothing should be counted: route=%d facet=%d", c.RouteCollapsed(), c.FacetSkipped())
	}
}

// The facet gate: five single-parameter entries + ten two-parameter combinations -- the
// single-parameter ones are all admitted, the combinations get only the extra allowance.
func TestCollectFacetExtraAllowance(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	names := []string{"a", "b", "c", "d", "e"}
	var found []string
	for _, n := range names {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	pairs := 0
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", names[i], names[j]))
			pairs++
		}
	}
	next := c.collect(found)
	if want := len(names) + facetExtraAllowance; len(next) != want {
		t.Errorf("should admit %d (five single parameters + %d extra slots), got %d", want, facetExtraAllowance, len(next))
	}
	if want := pairs - facetExtraAllowance; c.FacetSkipped() != want {
		t.Errorf("should block %d combinations, got %d", want, c.FacetSkipped())
	}
}

// A combination that introduces a parameter name not seen before is admitted and does not use up
// an extra slot.
func TestCollectFacetNovelNameIsAdmitted(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	// first use up the extra slots
	var found []string
	for _, n := range []string{"a", "b", "c", "d"} {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			n := []string{"a", "b", "c", "d"}
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", n[i], n[j])) // 6 combinations, exactly enough to use them up
		}
	}
	c.collect(found)
	if c.FacetSkipped() != 0 {
		t.Fatalf("six combinations use up the slots exactly, nothing should be blocked: %d", c.FacetSkipped())
	}
	// the slots are gone: one more combination of known names is blocked; the one carrying the new name z is still admitted
	next := c.collect([]string{
		"http://a.example.com/s?a=2&b=2&c=2",
		"http://a.example.com/s?a=3&z=3",
	})
	if len(next) != 1 || !strings.Contains(next[0], "z=3") {
		t.Errorf("only the one carrying the new name z should be admitted, got %v", next)
	}
	if c.FacetSkipped() != 1 {
		t.Errorf("should block 1, got %d", c.FacetSkipped())
	}
}

// The count only counts URLs that were "fetched before, not fetched now": once the slots are used
// up, the later URLs on the same signature are dropped by "at most three per signature" as before
// and are no longer counted one by one as blocked by the facet gate.
func TestCollectFacetCountsOnlyWhatWouldHaveBeenCrawled(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	var found []string
	for _, n := range []string{"a", "b", "c", "d"} {
		found = append(found, "http://a.example.com/s?"+n+"=1")
	}
	for i := 0; i < 4; i++ {
		for j := i + 1; j < 4; j++ {
			n := []string{"a", "b", "c", "d"}
			found = append(found, fmt.Sprintf("http://a.example.com/s?%s=1&%s=1", n[i], n[j]))
		}
	}
	c.collect(found) // use up the six extra slots
	// ten distinct values of the same combination (a,b): before, at most three were fetched, now none is -- it should count 3, not 10
	var more []string
	for i := 2; i < 12; i++ {
		more = append(more, fmt.Sprintf("http://a.example.com/s?a=%d&b=%d", i, i))
	}
	if next := c.collect(more); len(next) != 0 {
		t.Fatalf("the slots are already used up, a combination of the same names should not be admitted: %v", next)
	}
	if got, want := c.FacetSkipped(), maxPagesPerEndpoint-1; got != want {
		// the (a,b) signature already took 1 slot among the six admitted combinations, leaving only maxPagesPerEndpoint-1 that would originally have been fetched
		t.Errorf("FacetSkipped = %d, want %d (only counting what would have been fetched)", got, want)
	}
}

// The extra slots are counted separately per (host, path shape); URLs that are all route
// parameters, or that have only one ordinary parameter name, are not limited.
func TestCollectFacetIsPerPathAndExemptsSimpleShapes(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	build := func(path string) []string {
		var f []string
		for _, n := range []string{"a", "b", "c", "d", "e"} {
			f = append(f, "http://a.example.com"+path+"?"+n+"=1")
		}
		for i, x := range []string{"a", "b", "c", "d", "e"} {
			for _, y := range []string{"a", "b", "c", "d", "e"}[i+1:] {
				f = append(f, fmt.Sprintf("http://a.example.com%s?%s=1&%s=1", path, x, y))
			}
		}
		return f
	}
	c.collect(build("/p1"))
	skippedAfterP1 := c.FacetSkipped()
	if skippedAfterP1 == 0 {
		t.Fatal("the fixture is wrong: /p1 should have used up the extra slots")
	}
	c.collect(build("/p2"))
	if got := c.FacetSkipped(); got != 2*skippedAfterP1 {
		t.Errorf("/p2 should have extra slots of its own and block as many as /p1 (%d), cumulative got %d", skippedAfterP1, got)
	}

	before := c.FacetSkipped()
	next := c.collect([]string{
		"http://a.example.com/p3?page=home&view=grid", // all route parameters
		"http://a.example.com/p3?page=about&view=list",
		"http://a.example.com/p3?page=news&view=grid",
		"http://a.example.com/p3?sort=asc&page=home", // only one ordinary parameter name (sort)
		"http://a.example.com/p3?sort=desc&page=about",
	})
	if len(next) != 5 {
		t.Errorf("route parameters do not count as facets and one ordinary parameter name is not limited either, all should be admitted, got %d/5: %v", len(next), next)
	}
	if c.FacetSkipped() != before {
		t.Errorf("these URLs should not be blocked by the facet gate, got %d blocked on top", c.FacetSkipped()-before)
	}
}

// The state must not grow without bound as the number of URLs grows: the path count and the route
// key count each have a cap, and beyond it the behaviour falls back to the original one (only the
// optimisation is lost).
func TestCrawlGateStateIsBounded(t *testing.T) {
	enableFacetGate(t)
	c := rcBare(t)
	c.cfg.MaxPages = 1 << 30
	var found []string
	n := facetMaxPaths + routeMaxKeys/2
	for i := 0; i < n; i++ {
		// each path carries one route parameter and one ordinary parameter, so it stretches facet and routeVals at the same time
		found = append(found, fmt.Sprintf("http://a.example.com/p%d?page=home&q=1", i))
	}
	c.collect(found)
	if len(c.facet) > facetMaxPaths {
		t.Errorf("facet state has %d entries, over the cap %d", len(c.facet), facetMaxPaths)
	}
	if len(c.routeVals) > routeMaxKeys {
		t.Errorf("route value keys %d, over the cap %d", len(c.routeVals), routeMaxKeys)
	}
	if len(c.routeCombos) > routeMaxKeys {
		t.Errorf("route combination keys %d, over the cap %d", len(c.routeCombos), routeMaxKeys)
	}
	// the number of parameter names on a single path has a cap too
	c2 := rcBare(t)
	for i := 0; i < facetMaxNamesPerPath+20; i++ {
		c2.collect([]string{fmt.Sprintf("http://a.example.com/wide?name%d=1", i)})
	}
	if got := len(c2.facet["a.example.com/wide"].names); got > facetMaxNamesPerPath {
		t.Errorf("parameter names on a single path %d, over the cap %d", got, facetMaxNamesPerPath)
	}
}

// control: the destructive verdict has not been loosened one step -- a logout/delete and the like
// inside a route value still skips the whole URL, and does not use up a route slot or a facet slot.
func TestGatesDoNotLoosenDangerousBan(t *testing.T) {
	c := rcBare(t)
	next := c.collect([]string{
		"http://a.example.com/x.php?page=logout",
		"http://a.example.com/x.php?tab=delete-account",
		"http://a.example.com/x.php?view=exit&sort=a",
		"http://a.example.com/x.php?mod=remove&c=purge",
		"http://a.example.com/x.php?page=home", // a normal one is still admitted
	})
	if len(next) != 1 || !strings.HasSuffix(next[0], "page=home") {
		t.Errorf("only page=home should be admitted, got %v", next)
	}
	if got := len(c.routeVals["a.example.com/x.php|page"]); got != 1 {
		t.Errorf("a skipped destructive value should not use up a route slot, page should have only home, got %d", got)
	}
}

// control: the digit/hex/UUID folding inside a path is untouched (the gate only calls it, it does
// not change it).
func TestNumericFoldingUntouched(t *testing.T) {
	for in, want := range map[string]string{
		"/order/10086/detail":                     "/order/{n}/detail",
		"/img/0123456789abcdef":                   "/img/{hash}",
		"/u/123e4567-e89b-12d3-a456-426614174000": "/u/{uuid}",
		"/plain/path":                             "/plain/path",
	} {
		if got := digitsToPlaceholder(in); got != want {
			t.Errorf("digitsToPlaceholder(%q) = %q, want %q", in, got, want)
		}
	}
}
