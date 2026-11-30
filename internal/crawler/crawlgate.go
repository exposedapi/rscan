package crawler

import (
	"net/url"
	"sort"
	"strings"
)

// The two "signature" gates on the crawl queue: faceted navigation and value routing.
//
// The endpoint signature = method + host + path shape + sorted parameter names, and at most
// maxPagesPerEndpoint instances are fetched per signature. This rule is very accurate for detail pages
// where "the parameter names are the same and the values differ", but on two kinds of site it goes
// wrong at both ends:
//
//	faceted navigation  /shop?color=a&size=b&brand=c ... every page offers a "one more filter condition"
//	           link, every subset of the parameter names is a new signature, so k filter conditions are
//	           2^k signatures with three pages fetched each.
//	           Measured at k=8 it fetched 277 pages, while these pages are one and the same template
//	           and there are only 10 injection points.
//	value routing       index.php?page=X, ?mod=, ?r=, ThinkPHP's ?m=&c=&a=, Joomla's ?option=&view= --
//	           the value of X decides which handler is run, while the parameter names stay the same
//	           forever, so the whole site is folded into three pages and not one of the forms in the
//	           remaining handlers is seen (only 3 of 12 handlers were fetched).
//
// The two gates point in opposite directions: the first pulls back the pages that are too many, the
// second lets out the pages that were folded by mistake.
// Both act only on "whether it is queued for crawling or not", injection points are still registered for
// every discovered URL as before (pointsFromURL is unaffected).
//
// How the two gates work together: a routing parameter whose value has already been expanded into the
// signature no longer counts as a "filter condition" (a value-routed page is a handler, not a filter
// variant of the same template), otherwise a URL made up entirely of routing parameters such as
// ?m=Home&c=X would be stuck behind the faceted gate's extra slots. Conversely, the Cartesian product of
// the values of several routing parameters is held down by routeComboCap, so that the faceted explosion
// does not come back under a different parameter name.

// facetGateEnabled is the master switch of the faceted-navigation gate, off by default.
//
// It is off because a review proved on a constructed site that it loses pages: on a "front controller"
// site whose parameter names are not among those twelve of value routing and that needs a combination of
// names to reach different pages, in a fixture of 15 combination pages each linking to a page of its
// own, 4 pages could not be fetched once the extra slots were used up (20 findings became 16); and on a
// site where only one particular three-filter-condition combination links to one particular handler, at
// depth 4 and above it used to be fetched and now is not. What it buys in return is only "fetching fewer
// permutations of one and the same template" -- efficiency, not new findings (the injection point count
// is exactly the same), and it has only been measured on a fixture, with not one piece of evidence of a
// gain on a real site. With no evidence of a gain and evidence of a loss, "no negative optimisations"
// says it should not be on.
//
// Both the code and the tests are kept (the tests turn the switch on); to turn it on, all that is needed
// is to change this to true and verify it once against a real faceted-navigation site.
var facetGateEnabled = false

// facetExtraAllowance is the extra crawl slots shared, on one and the same path, by URLs that are
// "only a new combination of known parameter names".
//
// Six: on the faceted-navigation fixture (k=8, three values per filter condition), eight single-parameter
// entries fetch three pages each = 24 pages, plus these six combination pages and the home page, 31
// pages in all, against 277 pages without this gate; the injection point and endpoint counts are exactly
// the same.
// Leaving a few rather than none is because on some sites only one particular parameter combination
// links to one particular handler, and if not a single combination page were fetched that route would be
// cut off (see TestFacetCombinationStillReachable).
const facetExtraAllowance = 6

// facetMaxNamesPerPath is how many different parameter names are recorded at most on a single path.
//
// Dozens of different parameter names showing up on one path is itself a signal that the parameter is
// being used as an enumerated input, not a real filter condition.
// Once the record is full, a new name never counts as "new" (it goes through the extra slots), so the
// state does not grow without bound as the number of URLs grows.
const facetMaxNamesPerPath = 64

// facetMaxPaths is for how many (host, path shape) pairs the faceted state is recorded at most.
//
// Beyond that, new paths are no longer limited (it falls back to the original behaviour), which loses
// only the optimisation, not coverage.
// Each piece of state is a small map; twenty thousand of them take about ten-odd megabytes, less than
// seenURL takes for the same number of URLs.
const facetMaxPaths = 20000

// routeValueCap is how many different values are allowed to become part of the signature in their own
// right on each (host, path shape, routing parameter name).
//
// Eight: a site's top-level entries (home, about, products, news ...) are usually of this order,
// and values beyond that are mostly data such as content IDs, not handlers. Values over the cap fall
// back to the original signature and still share those original three slots -- coverage can only be
// more than before, never less.
const routeValueCap = 8

// routeComboCap is how many routing value combinations are allowed to become signatures in their own
// right on each (host, path shape).
//
// Sixteen: the cap of eight values per parameter name only governs a single parameter, it cannot hold
// down the Cartesian product of several routing parameters -- ?tab=&view=&mod=, three parameters with
// eight values each, is 512 combinations, which is the same kind of explosion as faceted navigation,
// only under different parameter names. Sixteen is enough to hold a real two-level route such as
// "module x controller", that is, twice the single-parameter cap; combinations beyond that fall back to
// the original signature and share those original three slots.
const routeComboCap = 16

// routeValueMaxLen is how long at most a string that can serve as a routing value may be.
//
// Handler names are all short (home, com_content, site/index). Anything longer is mostly a search term
// or a whole chunk of data, which should not enter the signature, and this also avoids storing a pile of
// long strings in memory.
const routeValueMaxLen = 64

// routeMaxKeys is how many keys (host, path shape[, parameter name]) the routing value set and the value
// combination set each record at most.
//
// Same reasoning as facetMaxPaths: beyond that, new keys no longer expand the signature and it falls
// back to the original behaviour.
const routeMaxKeys = 20000

// routeViewNames holds the parameter names whose "value decides which view is rendered".
//
// Only view-selection names are accepted. Those carrying an action meaning (action, act, do, op, cmd,
// task, method, func, fn, step) are all refused: the scanner only reads, never writes, and the different
// values of that kind of parameter very often correspond precisely to handlers with side effects such as
// "delete", "submit" or "next step", so expanding them into separate pages and fetching them amounts to
// clicking them systematically.
// The destructive verdict (config.IsDangerous) only looks at the keywords in the path and in the whole
// URL, it does not check value by value, so this layer must refuse them at the source. The same goes for
// a value carrying a verb, see routeVerbTokens.
var routeViewNames = map[string]bool{
	"page": true, "mod": true, "module": true, "view": true, "tab": true, "route": true,
	"r": true, "c": true, "m": true, "option": true, "controller": true, "section": true,
}

// routeVerbTokens holds the verb words that "carry a state-changing meaning". As soon as one word in a
// value (split on - _ . / and on camel case) is in the table, that value is not expanded into a route.
//
// Excluding action parameters by name (routeViewNames) is not enough: the value of a view-selection
// parameter such as ?mod=disable_user or ?page=cancel_order can just as well be a handler with side
// effects, while config.IsDangerous recognises only one keyword table, and the verbs that are not in
// that table (ban, disable, cancel, revoke, clear, empty, terminate, uninstall ...)
// it cannot block. The scanner only reads, never writes, and must not expand this kind of value one by
// one and visit them.
// Whole-word matching, not substring: newsletter, payment, orders, runtime and the like are unaffected.
var routeVerbTokens = map[string]bool{
	"ban": true, "disable": true, "enable": true, "cancel": true, "revoke": true, "clear": true,
	"empty": true, "terminate": true, "uninstall": true, "install": true, "restart": true,
	"reboot": true, "shutdown": true, "stop": true, "start": true, "kill": true, "reset": true,
	"flush": true, "purge": true, "drop": true, "delete": true, "remove": true, "logout": true,
	"logoff": true, "signout": true, "unsubscribe": true, "approve": true, "reject": true,
	"publish": true, "unpublish": true, "activate": true, "deactivate": true, "backup": true,
	"restore": true, "import": true, "export": true, "sync": true, "run": true, "execute": true,
	"exec": true, "send": true, "pay": true, "buy": true, "order": true, "checkout": true,
	"confirm": true, "submit": true, "upgrade": true, "update": true, "save": true, "create": true,
	"add": true, "edit": true, "new": true,
}

// routeVerbMaxLen is the length of the buffer used when matching verb words: longer than the longest
// word in the table (unsubscribe, 11 letters), so a longer word cannot possibly be in the table and the
// comparison is given up outright. The buffer sits on the stack, so the matching itself produces no
// allocation.
const routeVerbMaxLen = 16

// routePagerWords holds the "page turning" kind of words: they are navigation, not handlers.
var routePagerWords = map[string]bool{
	"next": true, "prev": true, "previous": true, "last": true, "first": true,
	"more": true, "older": true, "newer": true,
}

// routePagerMaxPrefix is how many letters at most the letter prefix may have in a "letter prefix +
// digits" pager.
//
// Six: p, pg, tab, page and pages are all within it, and a longer prefix is mostly a real name.
// Together with the digit/hexadecimal/UUID/random-string criteria above, it covers the common forms of
// page turning (p2, page-2, page_4, tab2, pg3).
const routePagerMaxPrefix = 6

// facetState is the faceted state on one (host, path shape).
type facetState struct {
	names map[string]bool // the parameter names already seen on this path
	extra int             // the extra slots already used up
}

// queryGate is what the two gates need once a URL carrying a query string has been taken apart.
// It is only built for a URL with a ?; a URL without a query string (the vast majority) does not take a
// single extra step.
type queryGate struct {
	pathKey string   // host + path shape
	names   []string // the parameter names taking part in the faceted verdict, sorted, excluding the routing parameters already expanded into the signature
	routes  []routeVal
	// overflow true means some routing value could not be expanded into the signature because "the
	// number of values is already full".
	overflow bool
	// suffix is the routing value part finally joined into the signature, empty means nothing was expanded.
	suffix string
	// verbLike true means the value of a view-selection parameter carries a state-changing verb. Such a
	// URL expands no route at all (its routing parameters fall back to ordinary parameter names), is
	// folded by the original signature, and can only use the part of those original three slots that
	// routed pages have not taken -- the number fetched cannot be more than before.
	verbLike bool
	// baseSig is the endpoint signature before the routing values were joined on (filled in by the caller, collect).
	baseSig string
}

// routeVal is one routing value entering the signature.
type routeVal struct {
	name, value string
	key         string // the key of routeVals
	param       string // the original form of the parameter name in the query string (used to fall back to an ordinary parameter name under verbLike)
}

// routeKind is the classification of a value within value routing.
type routeKind int

const (
	routeKindData    routeKind = iota // data (page turning, IDs, tokens, strings of the wrong shape): not expanded
	routeKindHandler                  // looks like a handler name: expanded
	routeKindVerb                     // the shape looks like a handler name, but it carries a state-changing verb: not expanded, and the whole URL is not expanded either
)

// routeValueOK judges whether a value looks like a "handler name".
//
// Four layers of judgement. Shape: it starts with a letter, is made up of letters, digits, underscores
// and hyphens, and may be split into segments by a single . or /
// (site/index, admin.php, com_content); nothing else qualifies -- a scheme, a query string, path
// traversal such as "../" and a whole percent-encoded URL are none of them handler names. This layer was
// added from real measurements: in archive URLs ?r= is often a redirect target
// (?r=http://x.example), and ?page= often has somebody else's scanned-in ../../etc/passwd hanging off it,
// so expanding them as routes amounts to sending the probe traffic in the archives at the target again.
//
// Verb: one with a word that is a state-changing verb (cancel_order, disable_user, ban ...) is not a
// handler, see routeVerbTokens.
//
// Page turning: a letter prefix + digits (p2, page-2, tab2, pg3) and words such as next/prev/older/newer
// are page turning, not handlers.
//
// Data: numbers, hexadecimal strings, UUIDs and random tokens are data, not routes -- the criteria reuse
// the path-folding set directly (digitsToPlaceholder), so page turning such as ?page=2 ... ?page=40 is
// folded as before and not one of them is let out.
func routeValueOK(v string) bool {
	return routeValueKind(v) == routeKindHandler
}

// routeValueKind is the full version of routeValueOK: besides "is it a handler name", it also separates
// out the "right shape, but carries a verb" class, so the caller knows this URL has a value worth being
// wary of.
func routeValueKind(v string) routeKind {
	if !routeValueShapeOK(v) {
		return routeKindData
	}
	// the verb check comes before the page-turning / data checks: a value carrying a verb has to be recognised whether or not it looks hexadecimal (add, bad ...)
	if hasVerbToken(v) {
		return routeKindVerb
	}
	if looksLikePagination(v) {
		return routeKindData
	}
	if digitsToPlaceholder("/"+v) != "/"+v {
		return routeKindData
	}
	return routeKindHandler
}

// routeValueShapeOK looks at the shape only: starts with a letter, letters/digits/underscores/hyphens,
// segments split by a single . or /, and does not end with a separator.
func routeValueShapeOK(v string) bool {
	if v == "" || len(v) > routeValueMaxLen {
		return false
	}
	sep := true // the previous character was a separator (or nothing has started yet): no separator may go here
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			sep = false
		case c >= '0' && c <= '9', c == '_', c == '-':
			if i == 0 {
				return false // must start with a letter
			}
			sep = false
		case c == '.', c == '/':
			if sep {
				return false
			}
			sep = true
		default:
			return false
		}
	}
	return !sep // must not end with a separator
}

// looksLikePagination judges whether a value is page turning: at most routePagerMaxPrefix letters, an
// optional - _ or space, then a run of digits (case-insensitive), or else one of the words
// next/prev/previous/last/first/more/older/newer.
func looksLikePagination(v string) bool {
	if routePagerWords[strings.ToLower(v)] {
		return true
	}
	i := 0
	for i < len(v) && v[i]|0x20 >= 'a' && v[i]|0x20 <= 'z' {
		i++
	}
	if i > routePagerMaxPrefix {
		return false
	}
	if i < len(v) && (v[i] == '-' || v[i] == '_' || v[i] == ' ') {
		i++
	}
	if i >= len(v) {
		return false // no digits: an all-letter word is not page turning
	}
	for ; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// hasVerbToken judges whether a value contains a state-changing verb word. Words are split on - _ . /,
// and an upper-case letter immediately after a lower-case letter or a digit also counts as a word
// boundary (cancelOrder splits into cancel and Order); each word is looked up case-insensitively in
// routeVerbTokens.
// It produces no allocation: the word lives in a fixed-length buffer on the stack.
func hasVerbToken(v string) bool {
	var buf [routeVerbMaxLen]byte
	n := 0
	tooLong := false
	// flush ends the current word: it returns true on a verb match, and clears the buffer.
	flush := func() bool {
		hit := n > 0 && !tooLong && routeVerbTokens[string(buf[:n])]
		n, tooLong = 0, false
		return hit
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '-' || c == '_' || c == '.' || c == '/':
			if flush() {
				return true
			}
			continue
		case c >= 'A' && c <= 'Z':
			if i > 0 && (v[i-1] >= 'a' && v[i-1] <= 'z' || v[i-1] >= '0' && v[i-1] <= '9') && flush() {
				return true
			}
			c |= 0x20
		}
		if n < len(buf) {
			buf[n] = c
			n++
		} else {
			tooLong = true
		}
	}
	return flush()
}

// newQueryGate takes a URL apart. It returns nil when there is no query string, or when parsing failed.
func newQueryGate(raw string) *queryGate {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	g := &queryGate{pathKey: u.Host + digitsToPlaceholder(u.Path)}
	for k, vs := range q {
		lk := strings.ToLower(k)
		if routeViewNames[lk] && len(vs) > 0 {
			switch routeValueKind(vs[0]) {
			case routeKindHandler:
				g.routes = append(g.routes, routeVal{name: lk, value: vs[0], key: g.pathKey + "|" + lk, param: k})
				continue
			case routeKindVerb:
				g.verbLike = true
			}
		}
		g.names = append(g.names, k)
	}
	if g.verbLike {
		// a value carrying a verb is present: the whole URL is not expanded, the remaining routing parameters fall back to ordinary parameter names, and it is folded by the original signature.
		for _, r := range g.routes {
			g.names = append(g.names, r.param)
		}
		g.routes = nil
	}
	sort.Strings(g.names)
	sort.Slice(g.routes, func(i, j int) bool { return g.routes[i].name < g.routes[j].name })
	return g
}

// routeSuffix returns the routing value part to be joined onto the end of the endpoint signature (the
// caller holds c.mu).
//
// Every value has either been seen on this (path, parameter name) or the eight slots are not yet full;
// the combination as a whole has either been seen or the combination slots are not yet full. A value
// that does not satisfy this falls back to the original signature (overflow).
//
// This only looks up, it does not record: a value is recorded by routeCommit only after the URL has
// really passed every gate and been queued, so that a URL blocked by another gate does not take up one
// of the eight slots for nothing.
func (c *Crawler) routeSuffix(g *queryGate) string {
	if len(g.routes) == 0 {
		return ""
	}
	var parts []string
	newKeys := 0 // how many keys this URL would create: the cap has to count them in as well, otherwise one URL carrying several routing parameter names would cross the line
	for i := range g.routes {
		r := &g.routes[i]
		set := c.routeVals[r.key]
		if set == nil {
			if len(c.routeVals)+newKeys >= routeMaxKeys {
				g.overflow = true // too many keys, no more expanding for new keys
				r.key = ""
				continue
			}
			newKeys++
		}
		if !set[r.value] && len(set) >= routeValueCap {
			g.overflow = true
			r.key = ""
			continue
		}
		parts = append(parts, r.name+"="+r.value)
	}
	if len(parts) == 0 {
		return ""
	}
	suffix := "|" + strings.Join(parts, "&")
	// the value combinations need a cap too: eight values on a single parameter cannot hold down the Cartesian product of several routing parameters.
	combos := c.routeCombos[g.pathKey]
	if !combos[suffix] && (len(combos) >= routeComboCap || (combos == nil && len(c.routeCombos) >= routeMaxKeys)) {
		g.overflow = true
		for i := range g.routes {
			g.routes[i].key = ""
		}
		return ""
	}
	g.suffix = suffix
	return suffix
}

// routeCommit records the routing values this URL brought into the signature (the caller holds c.mu).
func (c *Crawler) routeCommit(g *queryGate) {
	if g.suffix != "" {
		combos := c.routeCombos[g.pathKey]
		if combos == nil {
			combos = map[string]bool{}
			c.routeCombos[g.pathKey] = combos
		}
		combos[g.suffix] = true
		// a routed page takes a slot of the original signature too, only for the bookkeeping of verbLike URLs (a routed page is not itself limited by the original signature's slots).
		if _, ok := c.routedUnder[g.baseSig]; ok || len(c.routedUnder) < routeMaxKeys {
			c.routedUnder[g.baseSig]++
		}
	}
	for _, r := range g.routes {
		if r.key == "" {
			continue // a value that did not make it into the signature is not recorded
		}
		set := c.routeVals[r.key]
		if set == nil {
			set = map[string]bool{}
			c.routeVals[r.key] = set
		}
		set[r.value] = true
	}
}

// facetAdmit judges whether a URL carrying a query string can be queued for crawling (the caller holds
// c.mu).
//
// The rule: if a parameter name not seen before shows up on this path it is let through; otherwise it is
// only yet another combination of known parameter names, and has to be deducted from the
// facetExtraAllowance extra slots shared by this path.
// A URL with only one parameter name (routing parameters do not count) is not limited -- they fall under
// "at most three per signature", and that rule was accurate for them in the first place.
func (c *Crawler) facetAdmit(g *queryGate) bool {
	if !facetGateEnabled || len(g.names) == 0 {
		return true
	}
	st := c.facet[g.pathKey]
	if st == nil {
		if len(c.facet) >= facetMaxPaths {
			return true
		}
		st = &facetState{names: map[string]bool{}}
		c.facet[g.pathKey] = st
	}
	novel := false
	for _, n := range g.names {
		if st.names[n] {
			continue
		}
		if len(st.names) >= facetMaxNamesPerPath {
			continue
		}
		st.names[n] = true
		novel = true
	}
	if len(g.names) < 2 || novel {
		return true
	}
	if st.extra >= facetExtraAllowance {
		return false
	}
	st.extra++
	return true
}
