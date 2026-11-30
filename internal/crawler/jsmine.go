package crawler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// The typical forms a front-end script uses to read the URL.
//
// Parameter names are only mined from scripts in which these forms appear. Without that
// threshold, an object key access in any piece of JS at all would be taken for a candidate
// parameter, and the noise would drown out the handful that are genuinely useful.
var urlReadRe = regexp.MustCompile(
	`location\s*\.\s*(hash|search|href)|URLSearchParams|getParameterByName|getUrlVars?|getVars|parseQuery|queryString|\bqs\s*\.\s*parse`)

// Forms that look like "take a value out of the parse result by name".
//
// Bracket key access such as getVars['search_api_fulltext'] is the most common shape, and it is
// exactly how the vulnerable parameter was exposed in the real-world case.
//
// What precedes the square bracket may be an identifier, a closing round bracket or a closing
// square bracket, so that forms like parseQuery(location.hash)['x'] and arr[0]['x'] match as
// well; recognising only identifiers would miss a lot of real code.
var bracketKeyRe = regexp.MustCompile(`[A-Za-z0-9_$)\]]\s*\[\s*["']([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']\s*\]`)

// Query parameter names inside URL literals, in the form "?ark=" or "&highlight=".
//
// When the front end assembles a URL the parameter name often appears only in a fragment like
// this, which is neither a bracket key access nor a get call. That is how the vulnerable
// parameter was exposed in the real-world case: the bundle held just the one trace, "&ark=/ark:/".
var urlParamRe = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)

// quotedRe picks out the string literals in JS.
//
// The parameter-name rules must be confined to matching inside strings. Run them over the whole
// body of code and the ternary expression a?b=c is taken for a query parameter b; in a minified
// bundle there are hundreds of such mismatches, the slots fill up with single-letter noise in an
// instant, and the real parameter names cannot get in.
var quotedRe = regexp.MustCompile(`["']([^"'
]{2,300})["']`)

// mineURLParams looks for parameter names of the form ?name= or &name= inside string literals only.
func mineURLParams(js string) []string {
	var out []string
	for _, q := range quotedRe.FindAllStringSubmatch(js, 20000) {
		lit := q[1]
		if !strings.ContainsAny(lit, "?&") {
			continue
		}
		for _, m := range urlParamRe.FindAllStringSubmatch(lit, 12) {
			out = append(out, m[1])
		}
		if len(out) > 400 {
			break
		}
	}
	return out
}

// Calls that take a parameter directly, such as searchParams.get('x') and getParameterByName('x').
var getterCallRe = regexp.MustCompile(`(?:\.get|getParameterByName|getParam|param)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']\s*\)`)

// Key names that are plainly not URL parameters; mining them would only waste probe quota.
var jsNoise = map[string]bool{
	"length": true, "value": true, "type": true, "class": true, "style": true,
	"data": true, "src": true, "href": true, "html": true, "text": true,
	"prototype": true, "constructor": true, "default": true, "options": true,
	"target": true, "event": true, "element": true, "node": true, "index": true,
	"width": true, "height": true, "top": true, "left": true, "display": true,
	"function": true, "object": true, "string": true, "number": true,
	"undefined": true, "null": true, "true": true, "false": true,
	"childNodes": true, "parentNode": true, "innerHTML": true, "className": true,
}

// maxMinedPerScript limits how many parameter names a single script can yield, so a large
// minified file cannot flood the screen.
//
// This number did not change, and neither did "which 32 are kept": it is still the first 32 by
// rule strength and then by position in the file, not one different from before the change (see
// MineParamNames). The downstream DOM detection takes only 12 names per page, so raising it would
// only leave more names lying idle in memory (one copy per script per page) without getting any
// single one tested one more time. The only thing to improve is "who comes first"; high-value
// names that cannot squeeze into the first 32 have a small extra allowance of their own, see
// maxMinedExtraPerScript.
const maxMinedPerScript = 32

// maxMinedExtraPerScript is how many recognised high-value names may be kept on top of "the first
// 32" (url, returnUrl, q and the like, scoring no lower than HighValueParamScore).
//
// Why "extra" and not "squeezed out": the site's own invented names among the first 32
// (build_dtl_cd, gugunCode and the like) are parameters written out plainly in the script, which
// has nothing to do with whether we recognise them, and they must not be kicked out just because
// a url turned up later -- sorting should only change the order, never who is on the list.
// Measured on the shared script of isale.land.example.com there were 59 candidates, and returnUrl
// and url, sitting beyond position 33, used to be thrown away entirely; now they make the list and
// come first, with all of the first 32 still there.
//
// Why 12: the downstream DOM detection tests only 12 names per page, so the extra allowance is
// aligned with it, and a "high-value name that was among the first 12 before the change" is not
// left untested because the extra allowance ran short. The vocabulary of high-value names is not
// large (the reflection, URL and template classes plus a few suffixes), and in one script the ones
// beyond position 32 are usually a single-digit count; keeping at most 12 more strings per script
// is negligible in memory.
const maxMinedExtraPerScript = 12

// cssWords holds the words which, appearing before a hyphen, mean this is not a URL parameter.
// CSS-in-JS inside bundle artifacts produces large numbers of key names like margin-top and
// aria-expanded.
var cssWords = map[string]bool{
	"margin": true, "padding": true, "border": true, "font": true, "text": true,
	"background": true, "flex": true, "grid": true, "align": true, "justify": true,
	"box": true, "list": true, "overflow": true, "white": true, "word": true,
	"line": true, "letter": true, "transform": true, "transition": true,
	"animation": true, "min": true, "max": true, "aria": true, "data": true,
	"webkit": true, "moz": true, "ms": true, "content": true, "pointer": true,
	"scroll": true, "sans": true, "serif": true, "object": true, "backdrop": true,
	"accept": true, "cache": true, "user": false,
}

// looksLikeStyleKey judges whether a name looks more like a style key or an attribute name than a
// URL parameter.
func looksLikeStyleKey(n string) bool {
	// A JS property path, for example e.constructor or meta.author
	if strings.Contains(n, ".") {
		return true
	}
	// Internal identifiers of bundlers and runtimes
	if strings.HasPrefix(n, "__") {
		return true
	}
	i := strings.IndexByte(n, '-')
	if i <= 0 {
		return false
	}
	return cssWords[strings.ToLower(n[:i])]
}

// minedCand is one candidate parameter name together with the grounds used to sort it.
type minedCand struct {
	name  string
	rule  int // which rule it came from: 0 URL literal, 1 parameter-getter call, 2 bracket key access; smaller is a stronger signal
	score int // paramScore: recognised high-value names (url, q, redirect...) score high, the site's own invented names always score lowest
}

// MineParamNames mines a piece of JS for possible URL parameter names.
//
// This path has to exist. Forms and links can only expose the parameters the server side knows
// about, while a parameter read purely by the front end is often written down only in a script --
// there is no form on the page and no link carries it, so no amount of crawling will see it. In
// the real-world case the vulnerable parameter happened to appear in the search form as well, but
// on a single-page application with no form at all, crawling links alone would have missed it
// completely.
//
// Which names are kept: first the first maxMinedPerScript by rule strength (the URL literal is the
// strongest) and then by order of appearance in the file -- that batch is exactly the same as
// before the change. On top of them, from the names beyond position 33, the recognised high-value
// names (scoring no lower than HighValueParamScore) top the list up by at most
// maxMinedExtraPerScript, highest score first. So the returned set is always a superset of "that
// batch from before the change", with at most maxMinedExtraPerScript more.
//
// The order of the names: by rule strength first, and within one rule the recognised high-value
// names come first (url, returnUrl, q and the like), while the rest, the site's own invented names,
// keep their order of appearance in the file.
//
// It used to be "sort by ASCII after taking the first 32". Sorting wiped out the strength
// information: the downstream DOM detection takes only the first 12 per page, so what it got was
// effectively the 12 earliest in the alphabet, and names like url and returnUrl, which should be
// tested the moment they appear, were thrown away entirely if they sat beyond position 33 --
// measured on 4 real bundle artifacts (35 to 65 candidates), every one of them hit this cap. Now
// the candidates still come only out of the original batch (not one extra byte is scanned), the
// first 32 are unchanged, they are merely sorted before being handed over, and a small extra
// allowance of high-value names is added.
func MineParamNames(js string) []string {
	// The threshold: the script either reads a URL or assembles one, otherwise nothing is mined.
	// Without a threshold, an object key access in any piece of JS would become a candidate parameter.
	if !readsURL(js) && !urlParamRe.MatchString(js) {
		return nil
	}

	seen := map[string]bool{}
	var cands []minedCand
	add := func(rule int, n string) {
		if n == "" || jsNoise[n] || jsNoise[strings.ToLower(n)] || seen[n] {
			return
		}
		if looksLikeStyleKey(n) {
			return
		}
		// Single-character parameter names must be kept: q, s, id and the like are the most common
		// search parameters. The cost is small -- fragment probing assembles all the candidate
		// parameters into one and the same URL in a single go, so a few more names only make the
		// URL longer and do not send one more request.
		seen[n] = true
		cands = append(cands, minedCand{name: n, rule: rule, score: paramScore(n)})
	}

	// The three rules are ordered by signal strength, the strong one runs first.
	//
	// The slots are limited, so the order decides outright how good the result is. Measured on a
	// 4MB bundle artifact: when the bracket-key-access rule ran first, the slots filled up
	// entirely with CSS-in-JS style keys and aria attributes, and the real vulnerable parameter
	// was squeezed out past the cap. Putting the rule that looks most like a URL parameter first
	// put it right.
	for _, n := range mineURLParams(js) {
		add(0, n)
	}
	// The last two rules run only while the slots above are not full, just as before: if the strong
	// rule already yielded 32, names from a weak rule sit behind them and cannot get a slot anyway,
	// so scanning several MB of full text for nothing is pointless.
	for i, re := range []*regexp.Regexp{getterCallRe, bracketKeyRe} {
		if len(cands) >= maxMinedPerScript {
			break
		}
		for _, m := range re.FindAllStringSubmatch(js, 800) {
			add(i+1, m[1])
		}
	}

	cands = keepMinedCands(cands)
	// A stable sort: the weaker rule goes last, within one rule the higher score comes first, and
	// equal scores keep their order in the file.
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.rule != b.rule {
			return a.rule < b.rule
		}
		return a.score > b.score
	})
	out := make([]string, len(cands))
	for i, c := range cands {
		// A name is a substring of the full script text, so keeping it as is would pin the whole
		// script (several MB) in memory for good -- and these names have to live alongside the
		// script cache and the page records until the scan ends. Copied out they take only a few
		// bytes.
		out[i] = strings.Clone(c.name)
	}
	return out
}

// keepMinedCands decides which candidates are kept: the first maxMinedPerScript, ordered by rule
// strength and position in the file, are kept as they are (exactly the same as before the change),
// and then from the candidates behind them the ones scoring no lower than HighValueParamScore top
// the list up by at most maxMinedExtraPerScript, highest score first.
//
// The argument must already be in "rule strength, then position in the file" order (which is how
// add puts them in). The return value keeps that order: the first 32 come first and the names
// topping it up follow in their own original positions, so that the stable sort afterwards can use
// position as its last tiebreaker.
func keepMinedCands(cands []minedCand) []minedCand {
	if len(cands) <= maxMinedPerScript {
		return cands
	}
	kept := append(make([]minedCand, 0, maxMinedPerScript+maxMinedExtraPerScript), cands[:maxMinedPerScript]...)
	var tail []int
	for i := maxMinedPerScript; i < len(cands); i++ {
		if cands[i].score >= HighValueParamScore {
			tail = append(tail, i)
		}
	}
	// The higher score tops up first; for equal scores the stable sort keeps the original order of positions
	sort.SliceStable(tail, func(a, b int) bool { return cands[tail[a]].score > cands[tail[b]].score })
	if len(tail) > maxMinedExtraPerScript {
		tail = tail[:maxMinedExtraPerScript]
	}
	sort.Ints(tail)
	for _, i := range tail {
		kept = append(kept, cands[i])
	}
	return kept
}

// ParamNameScore is the exported form of paramScore, for the DOM detection to rank the site-wide
// parameter names with.
func ParamNameScore(name string) int { return paramScore(name) }

// HighValueParamScore is the lower bound of the score for a "recognised high-value parameter name":
// at or above it are names of the reflection class (q, search), the URL class (url, redirect) and
// the template class (lang, tab), and below it are the site's own invented names, the ones that
// cannot be recognised.
const HighValueParamScore = scoreTemplate

// mergeRanked merges several lists, each already sorted, into one.
//
// It takes turns by rank: the 1st of each list goes in first, then the 2nd of each, and so on; of
// identical names only the earliest is kept. That way no script, however large, can squeeze out
// another script's top name -- concatenated end to end, the 1st name of the second script would
// land behind every name of the first.
func mergeRanked(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for rank := 0; ; rank++ {
		more := false
		for _, l := range lists {
			if rank >= len(l) {
				continue
			}
			more = true
			if n := l[rank]; !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		if !more {
			return out
		}
	}
}

// ScriptRefs holds the script resources on one page.
type ScriptRefs struct {
	Inline   []string // inline script contents
	External []string // absolute URLs of the external scripts
}

// The size cap for a single script. For the quotas on the number of scripts per page and
// site-wide, see scriptbudget.go.
const (
	// The size cap for a single script.
	//
	// This value was set to 1MB to begin with, and then a real site's main bundle turned out to be
	// 4MB, was skipped whole, and not one of the API paths and parameter names inside it was
	// mined. Modern front-end bundle artifacts are commonly several MB, so setting the cap too
	// conservatively amounts to excluding the single most valuable file.
	maxScriptBytes = 8 << 20
)

// mineScripts mines the candidate parameter names out of one page's scripts.
//
// External scripts are cached globally by URL. Dozens of pages on the same site usually reference
// the same batch of bundle artifacts, and without the cache downloading the scripts alone could
// exhaust the request budget.
// ScriptMine is everything read out of one page's scripts.
type ScriptMine struct {
	Params    []string        // candidate parameter names
	Paths     []string        // in-site paths
	Endpoints []MinedEndpoint // the correspondence between endpoints and their parameters
	// Messages are the message event handlers installed on the page.
	//
	// They answer the question that neither character probing nor taint tracking can: does this
	// page have a cross-window communication entry point, and does that entry point check the
	// origin. One that does not check the origin and also reaches a dangerous sink is a real entry
	// point that any web page at all can post data into.
	Messages []MessageHandler
	// Gadgets are the places in a script that "read a property that is never assigned, and that
	// value flows into a dangerous sink".
	//
	// This is the link in the chain that turns prototype pollution from a primitive into arbitrary
	// code execution. The bytes were in hand all along; pulling nothing but URLs out of these
	// scripts, as it used to, amounts to throwing away the most valuable information. See
	// jssink.go for the detail.
	Gadgets []GadgetRead
}

func (c *Crawler) mineScripts(ctx context.Context, base *url.URL, refs ScriptRefs) ScriptMine {
	// The list from each source (the inline scripts, each external script, the service worker) is
	// already sorted on its own, and at the end they are merged by rank into one page-level list
	// (mergeRanked), no longer re-sorted by ASCII.
	var lists [][]string
	add := func(names []string) {
		if len(names) > 0 {
			lists = append(lists, names)
		}
	}
	seenPath := map[string]bool{}
	var paths []string
	addPaths := func(ps []string) {
		for _, p := range ps {
			abs := resolve(base, p)
			if abs != "" && !seenPath[abs] {
				seenPath[abs] = true
				paths = append(paths, abs)
			}
		}
	}

	var endpoints []MinedEndpoint
	var msgs []MessageHandler
	var gadgets []GadgetRead
	var swRefsExt []string
	for _, raw := range refs.Inline {
		// The initial state stuffed into the page is JSON-escaped; without unescaping it, not one
		// URL matches.
		js := unescapeIfJSON(raw)
		add(MineParamNames(js))
		endpoints = append(endpoints, MineEndpoints(js)...)
		endpoints = append(endpoints, MineAbsEndpoints(js)...)
		msgs = append(msgs, MineMessageHandlers(js)...)
		gadgets = append(gadgets, MineGadgetReads(js)...)
		// The front-end route table is also often written out directly in an inline script.
		addPaths(MineRoutes(js))
	}

	fetched := 0
	for _, src := range refs.External {
		// Only newly fetched ones are counted. A script that hits the cache consumes no quota, so
		// what this gate holds back is "a single page eating the whole global quota in one go",
		// not "this page may only look at so many scripts".
		if fetched >= maxNewScriptsPerPage || ctx.Err() != nil {
			break
		}
		// Only same-origin scripts are fetched. A third-party library on a CDN is neither within
		// the authorised range nor likely to hold business parameters.
		u, err := url.Parse(src)
		if err != nil || !strings.EqualFold(u.Host, base.Host) { // the hostname is case-insensitive
			continue
		}
		if !c.cfg.InScope(src) {
			continue
		}

		// The cache, the quota and the failure retries are all booked against "the URL with the
		// session token stripped", while what is fetched is still the spelling first seen.
		//
		// Tomcat stamps every <script src> on every page with that request's session id, and
		// token-free entries such as the sitemap and the archives each open a new session -- so one
		// and the same script has dozens of spellings. Booked as they are, each spelling gets
		// fetched once and takes one quota slot (measured on a 40-page site, 60 requests became
		// 249) while the script contents are exactly identical.
		key := sessionKey(src)

		c.mu.Lock()
		cached, ok := c.scriptMined[key]
		if ok {
			c.mu.Unlock()
			add(cached)
			continue
		}
		// The quota is requested here, and only here -- a cache hit has already returned above.
		// The lock must be held until the request is through, otherwise under concurrent crawling
		// two pages would both see "one quota slot left" at the same time, both be let through,
		// and the quota would count for nothing.
		got := c.takeScriptSlot(key)
		c.mu.Unlock()
		if !got {
			// No break: carry on through this page and record the remaining reachable scripts
			// faithfully in the "held back by the quota" list. The number of requests not sent is
			// zero, and what it buys is an accurate figure -- reporting "1 held back" and
			// reporting "40 held back" are two completely different things to the user.
			continue
		}

		fetched++
		resp, err := c.cli.Do(ctx, newRequest(http.MethodGet, src))
		ok2 := err == nil && !resp.Blocked && len(resp.Body) <= maxScriptBytes
		var names []string
		if ok2 {
			body := resp.Text()
			names = MineParamNames(body)
			// While we are here, mine the in-site paths out of the script too. A bundle artifact
			// often hides an entry point no link on the page points at, which crawling <a> tags
			// alone would never reach.
			addPaths(MinePaths(body))
			// More valuable still is the correspondence between endpoints and parameters: the
			// application's own code states which parameters each endpoint accepts, and reading
			// that off is far more accurate than guessing.
			endpoints = append(endpoints, MineEndpoints(body)...)
			// Cross-host APIs in their full form. jsPathRe only recognises URLs starting with /, so
			// this class used to be entirely invisible.
			addPaths(MineAbsURLs(body))
			endpoints = append(endpoints, MineAbsEndpoints(body)...)
			// The registration call is mostly in an inline script, but it is not rare for a
			// framework to wrap it into its runtime
			swRefsExt = append(swRefsExt, MineServiceWorkers(body)...)
			// An external script is where message handlers mainly hide -- measured on
			// bns.example.com, that eval was written in milo.js while the page itself was spotless.
			msgs = append(msgs, MineMessageHandlers(body)...)
			// Dangerous data flows. The script has already been downloaded, and pulling nothing but
			// URLs out of it amounts to throwing away the most valuable information.
			gadgets = append(gadgets, MineGadgetReads(body)...)

			// One layer deeper: restore the source map to get the pre-bundling original, and fetch
			// the lazy chunks back. What a regex can recognise in a minified artifact is only a
			// part of it, and the home page of a single-page application loads only the one entry
			// chunk, while the remaining routes and API calls sit in chunks that were never loaded.
			deep := c.deepMine(ctx, src, body, 0)
			names = mergeRanked(names, deep.Params)
			addPaths(deep.Paths)
			endpoints = append(endpoints, deep.Endpoints...)
		}
		c.mu.Lock()
		if ok2 {
			c.scriptMined[key] = names
		} else {
			// A failed fetch must not be cached as "mined it, the result was empty".
			//
			// It used to write the cache on failure too, so the next page found ok true and the
			// contents empty and skipped straight past -- one timeout blinded the whole scan round
			// to this bundle artifact for good, and without any hint of it. Scripts are where
			// endpoints mainly hide, and losing one loses a whole field of view.
			//
			// But it must not retry without limit either: when a script that never opens is
			// referenced by dozens of pages, trying it once per page is dozens of wasted requests.
			// So there is a fixed retry count, and once it is used up the result settles as
			// "genuinely cannot be fetched" and is not touched again.
			c.noteScriptFailure(key)
		}
		c.mu.Unlock()
		add(names)
	}

	var swRefs []string
	for _, raw := range refs.Inline {
		js := unescapeIfJSON(raw)
		addPaths(MinePaths(js))
		addPaths(MineAbsURLs(js))
		// The registration call is written in an inline script in the vast majority of cases
		swRefs = append(swRefs, MineServiceWorkers(js)...)
	}

	swRefs = append(swRefs, swRefsExt...)

	// A service worker's precache manifest: the URL of every single page of a single-page
	// application is in it. It is not in a <script src>, it gets filtered out as a static asset
	// because of the .js suffix, and the registration call is mostly written in an inline script
	// that deep-mining never visits -- three gates stacked on top of each other, and not one byte
	// of it used to be read.
	if len(swRefs) > 0 && ctx.Err() == nil {
		sw := c.fetchServiceWorkers(ctx, base, swRefs)
		add(sw.Params)
		addPaths(sw.Paths)
		endpoints = append(endpoints, sw.Endpoints...)
	}

	return ScriptMine{
		Params:    mergeRanked(lists...),
		Paths:     paths,
		Endpoints: dedupeEndpoints(endpoints),
		Messages:  dedupeHandlers(msgs),
		Gadgets:   dedupeGadgetReads(gadgets),
	}
}

// dedupeEndpoints merges by path, joining the parameters that one and the same endpoint carries at
// the different code positions where it appears.
//
// While merging it also copies the path and the parameter names: they are substrings of the full
// script text, and an endpoint is registered as an injection point and lives until the scan ends,
// so without the copy every script that has an endpoint (a few hundred KB to several MB) is pinned
// in memory by one parameter name.
func dedupeEndpoints(in []MinedEndpoint) []MinedEndpoint {
	idx := map[string]int{}
	var out []MinedEndpoint
	for _, e := range in {
		e.Path = strings.Clone(e.Path)
		params := make([]string, len(e.Params))
		for i, p := range e.Params {
			params[i] = strings.Clone(p)
		}
		e.Params = params
		if i, ok := idx[e.Path]; ok {
			out[i].Params = dedupeStrings(append(out[i].Params, e.Params...))
			continue
		}
		idx[e.Path] = len(out)
		out = append(out, e)
	}
	return out
}

// maxPathsPerScript limits how many paths a single script can yield.
const maxPathsPerScript = 60

// MinePaths mines the in-site paths out of a piece of JS.
func MinePaths(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range jsPathRe.FindAllStringSubmatch(js, 600) {
		p := m[1]
		// A static asset is not an entry point; mining them would only burst the crawl queue
		if hasStaticSuffix(p) || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= maxPathsPerScript {
			break
		}
	}
	return out
}

// staticSuffixes holds the asset suffixes not worth fetching as a page entry point.
var staticSuffixes = []string{
	".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
	".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip",
	".map",
}

func hasStaticSuffix(p string) bool {
	q := p
	if i := strings.IndexByte(q, '?'); i >= 0 {
		q = q[:i]
	}
	low := strings.ToLower(q)
	for _, s := range staticSuffixes {
		if strings.HasSuffix(low, s) {
			return true
		}
	}
	return false
}

// The resource types worth following up among the runtime requests.
// A static asset is not an entry point; recording them would only burst the crawl queue.
var usefulResourceTypes = map[string]bool{
	"XHR":        true,
	"Fetch":      true,
	"Document":   true,
	"Script":     false, // scripts have a dedicated mining path of their own
	"Other":      true,
	"WebSocket":  false,
	"Stylesheet": false,
	"Image":      false,
	"Font":       false,
	"Media":      false,
}

// absorbRequests turns the requests a page sent while running into URLs that can be followed up,
// and at the same time generates injection points for those of them that carry query parameters.
//
// This is the most reliable class of finding: these requests were sent by the application itself,
// so the endpoint really exists and the parameter names and values are the ones the business was
// using all along; there is no question of guessing wrong or making something up out of thin air.
func (c *Crawler) absorbRequests(reqs []RenderRequest) []string {
	var out []string
	for _, r := range reqs {
		if !usefulResourceTypes[r.Type] {
			continue
		}
		if !c.cfg.InScope(r.URL) || c.cfg.IsDangerous(r.URL) {
			continue
		}
		if hasStaticSuffix(r.URL) {
			continue
		}
		method := strings.ToUpper(r.Method)
		if method == "" {
			method = http.MethodGet
		}
		// Only GET is followed up. A POST the application sent itself often changes data, and
		// replaying it has side effects.
		if method != http.MethodGet {
			continue
		}
		out = append(out, normalizeURL(r.URL))
	}
	return out
}

// shortenURL shortens a URL for single-line display in the log.
func shortenURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 70 {
		return u
	}
	return u[:40] + "..." + u[len(u)-25:]
}

// MinedEndpoint is one endpoint read out of a script together with its parameters.
type MinedEndpoint struct {
	Path   string
	Params []string
}

// paramFragRe matches a parameter fragment inside a URL being assembled, in the form "&ark=" or "?id=".
var paramFragRe = regexp.MustCompile(`["'][?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)

// endpointParamWindow is the character window after a path literal within which parameters are
// associated with it.
//
// When the front end assembles a URL it is usually a run of consecutive concat calls or a template
// string, with the path and each parameter next to one another. Measured on one real site: only 63
// characters separated the path literal from the vulnerable parameter. A window of a few hundred
// characters is enough to cover one complete assembly and still will not run over into the next
// piece of code.
const endpointParamWindow = 400

// MineEndpoints reads the "endpoint + parameters" correspondence out of a script.
//
// This is a different matter from guessing parameters. The application's own code states which
// parameters this endpoint accepts, and it is simply read off as written. In the real-world case
// that piece of code looked like this:
//
//	"/in/imageReader.xhtml?id=" ... .concat(a ? "&ark=/ark:/".concat(a) : "")
//
// The path and both parameter names are written inside one and the same URL assembly. Mining the
// path alone misses the parameters, and mining the parameters alone leaves it unknown which
// endpoint they belong to; the two only mean anything read together.
func MineEndpoints(js string) []MinedEndpoint {
	locs := jsPathRe.FindAllStringSubmatchIndex(js, 600)
	if len(locs) == 0 {
		return nil
	}

	var out []MinedEndpoint
	for k, loc := range locs {
		lit := js[loc[2]:loc[3]]
		path, params := splitPathQuery(lit)
		if path == "" || hasStaticSuffix(path) {
			continue
		}

		// Scan forward over one window, but not past the next path literal
		params = append(params, paramsInWindow(js, loc[1], windowEnd(js, loc[1], locs, k))...)

		if len(params) == 0 {
			continue
		}
		out = append(out, MinedEndpoint{Path: path, Params: dedupeStrings(params)})
		if len(out) >= 120 {
			break
		}
	}
	return out
}

// splitPathQuery splits "/a/b?x=" into the path and the parameter names.
func splitPathQuery(lit string) (string, []string) {
	i := strings.IndexByte(lit, '?')
	if i < 0 {
		return lit, nil
	}
	path := lit[:i]
	var params []string
	for _, pair := range strings.Split(lit[i+1:], "&") {
		if j := strings.IndexByte(pair, '='); j > 0 {
			params = append(params, pair[:j])
		}
	}
	return path, params
}

// queryNoise holds the names that "could never possibly appear in a query string".
//
// Keeping it separate from jsNoise is necessary, not fastidiousness. jsNoise holds back the DOM
// properties in object key accesses, and in that setting target, value and type really are all
// noise. But an endpoint parameter is read out of the ?name= of a real URL literal -- a target
// written in a query string is just target, and it is in fact one of the parameter names that turns
// up most often in open redirects and XSS.
//
// Merging the two tables into one amounts to trading noise on one side for missed findings on the
// other. Measured on bing.html: on the "?a=1&amp;target=2" entry, target was taken for a DOM
// property and dropped outright.
//
// So this table keeps only the JS internal identifiers: their appearing in a query string means
// nothing at all.
var queryNoise = map[string]bool{
	"prototype": true, "constructor": true, "__proto__": true,
	"innerhtml": true, "outerhtml": true, "textcontent": true,
	"classname": true, "childnodes": true, "parentnode": true,
	"nodetype": true, "nodename": true, "undefined": true,
}

// dedupeStrings merges a set of parameter names, stripping the HTML entity prefix and weeding out
// the JS internal identifiers along the way.
func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		// An &amp; in an HTML attribute leaves every parameter name carrying an extra amp; prefix.
		// Measured on bing.html: one and the same URL was read as
		// resMode,amp;op_usm,amp;wid,..., every parameter name wrong, and the probes sent for
		// nothing. Pages and scripts go down the same mining path, so stripping it in one place
		// here is the simplest thing to do.
		s = strings.TrimPrefix(s, "amp;")
		if s == "" || seen[s] || queryNoise[strings.ToLower(s)] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
