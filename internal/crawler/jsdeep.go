package crawler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ---------- source map ----------

// sourceMapRe matches the source map declaration at the end of a bundle.
//
// Both spellings have to be recognised: //# is the current standard, //@ is what older Chrome and old toolchains left behind.
var sourceMapRe = regexp.MustCompile(`[#@]\s*sourceMappingURL\s*=\s*([^\s'"*;]{1,512})`)

// SourceMapURL takes out the source map URL the script declares, or returns an empty string if there is none.
//
// An inline data: URI is ignored outright -- its content is already in this copy of the script text we hold,
// and requesting it again as a URL would be pointless.
func SourceMapURL(js string) string {
	// Only look at the tail: by the spec the declaration is written at the end of the file, while running the regex
	// over the whole text of a bundle of several MB is both slow and liable to run into string constants in the code.
	tail := js
	if len(tail) > 4096 {
		tail = tail[len(tail)-4096:]
	}
	m := sourceMapRe.FindStringSubmatch(tail)
	if m == nil {
		return ""
	}
	u := strings.TrimSpace(m[1])
	if u == "" || strings.HasPrefix(strings.ToLower(u), "data:") {
		return ""
	}
	return u
}

// sourceMap is the two fields in a source map file that we care about.
type sourceMap struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// MineSourceMap takes the original pre-bundle source code and the source file paths out of a source map.
//
// This is the step with the highest yield of all. In the bundled and minified artifact every variable name has been
// changed into a single letter, the route table and the API constants are mixed into one lump, and what the regexes
// can recognise is only a part of it; sourcesContent, on the other hand, holds the text as it was before minification
// -- parameter names, route definitions and API constants all sit there in the form a human wrote them, and running
// the existing mining logic over that gives a far cleaner result than running it over the minified artifact.
//
// The file paths in sources are useful in themselves: a path like src/views/admin/UserList.vue says outright which
// modules the application has, and is a clue for judging what else was not crawled.
func MineSourceMap(body []byte) (sources []string, content string) {
	var sm sourceMap
	if err := json.Unmarshal(body, &sm); err != nil {
		return nil, ""
	}
	var b strings.Builder
	for _, c := range sm.SourcesContent {
		if c == "" {
			continue
		}
		b.WriteString(c)
		// Insert one newline between the files, so that the end of the previous file and the start of the next one
		// do not stick together into a fake string that a regex could match.
		b.WriteByte('\n')
	}
	return sm.Sources, b.String()
}

// ---------- front-end route table ----------

// routePathRe matches the path field in a route configuration.
//
// React Router, Vue Router and Angular Router are configured differently, but they all converge on the single form
// path: "...", so one rule covers all three.
var routePathRe = regexp.MustCompile(`\bpath\s*:\s*["'` + "`" + `](/[^"'` + "`" + `\n]{0,160})["'` + "`" + `]`)

// routeElemRe matches routes written directly on a component in JSX.
var routeElemRe = regexp.MustCompile(`<Route[^>]{0,200}?\bpath\s*=\s*["'{]{1,2}(/[^"'}\n]{0,160})["'}]`)

// routeParamRe matches the placeholder segments in a route: :id, :slug? and the like.
var routeParamRe = regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]{0,40}\??`)

const maxRoutesPerScript = 80

// MineRoutes reads the front-end route table out of a script and fills the placeholder segments in so the paths can
// be requested directly.
//
// A single-page application's routes are taken over by the router inside the browser, there is no corresponding <a>
// tag on the page at all, and crawling links will never reach them. But the route table is written out plainly in the
// bundle -- reading it is not guessing, it is the application declaring for itself "these are the entry points I have".
//
// Placeholder segments have to be filled with concrete values to be requestable. Fill in 1 rather than a random
// string: numeric IDs are the most common, and the odds of one really existing are higher, so what comes back is a
// real page rather than an error page.
func MineRoutes(js string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= maxRoutesPerScript {
			return
		}
		p := normalizeRoute(raw)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, m := range routePathRe.FindAllStringSubmatch(js, -1) {
		add(m[1])
	}
	for _, m := range routeElemRe.FindAllStringSubmatch(js, -1) {
		add(m[1])
	}
	return out
}

// normalizeRoute turns one route definition into a path that can be requested directly.
func normalizeRoute(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" || !strings.HasPrefix(p, "/") {
		return ""
	}
	// Wildcard and optional segments have no corresponding real page, filling them in only gets an error page.
	if strings.Contains(p, "(") || strings.Contains(p, "[") {
		return ""
	}
	p = routeParamRe.ReplaceAllString(p, "1")
	p = strings.ReplaceAll(p, "/*", "/1")
	p = strings.ReplaceAll(p, "*", "")
	if strings.Contains(p, "//") {
		return ""
	}
	if hasStaticSuffix(p) {
		return ""
	}
	return p
}

// ---------- lazily loaded chunks ----------

// chunkRe matches the file names of other scripts referenced in a script.
var chunkRe = regexp.MustCompile(`["'` + "`" + `]([A-Za-z0-9_./\-]{1,200}\.js)(?:\?[^"'` + "`" + `]{0,80})?["'` + "`" + `]`)

const maxChunksPerScript = 40

// MineChunkURLs reads out of a script the other scripts it will load lazily.
//
// A single-page application has cut the great majority of its code into chunks loaded on demand, and the home page
// loads only the entry one. The remaining chunks hold all the other routes and API calls -- not fetching them back
// amounts to having looked at only one corner of the application. The chunk file names are written right there in the
// entry script, so just read them off.
//
// Relative paths are resolved against the directory the script itself sits in, rather than against the page URL. The
// "js/chunk-abc.js" written in the bundle means /static/js/chunk-abc.js; resolving against the page would work out to
// /js/chunk-abc.js, and none of them would be fetched.
//
// Two kinds of fake URL that are certain to 404 are blocked right here, so they do not take up deep-mining slots
// (every slot is one real request):
// one is the ones whose file name starts with a dot (the ".chunk.js" suffix fragment written on its own in the CRA
// runtime), the other is the "static/chunks/x.js" written relative to publicPath in the webpack runtime
// (see webpackPublicPath), which resolving against the script directory would give an extra directory level.
func MineChunkURLs(js string, scriptURL *url.URL) []string {
	if scriptURL == nil {
		return nil
	}
	dir := *scriptURL
	dir.RawQuery = ""
	dir.Fragment = ""
	if i := strings.LastIndexByte(dir.Path, '/'); i >= 0 {
		dir.Path = dir.Path[:i+1]
	}
	pubDir := webpackPublicPath(js, scriptURL)

	seen := map[string]bool{}
	var out []string
	for _, m := range chunkRe.FindAllStringSubmatch(js, -1) {
		if len(out) >= maxChunksPerScript {
			break
		}
		name := m[1]
		// A self-reference is pointless, and a source map is not a script either.
		if strings.HasSuffix(name, ".min.js.map") || name == "" {
			continue
		}
		// A file name starting with a dot is not a chunk, it is the suffix fragment used when concatenating a file name.
		// Only look at the last segment: a directory name starting with a dot (.well-known/app.js) is normal.
		if base := name[strings.LastIndexByte(name, '/')+1:]; base == "" || base[0] == '.' {
			continue
		}
		ref, err := url.Parse(name)
		if err != nil {
			continue
		}
		// A bare form with a directory in it (static/chunks/x.js) is relative to publicPath, not to the script;
		// the forms starting with ./ ../ / are unaffected by publicPath and go through the original resolution.
		root := &dir
		if pubDir != nil && strings.Contains(name, "/") &&
			!strings.HasPrefix(name, "./") && !strings.HasPrefix(name, "../") && !strings.HasPrefix(name, "/") {
			root = pubDir
		}
		abs := root.ResolveReference(ref)
		abs.RawQuery = ""
		abs.Fragment = ""
		s := abs.String()
		if s == scriptURL.String() || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// publicPathNeedles is the start of the few ways the webpack runtime assigns publicPath:
// __webpack_require__.p = "/_next/" (unminified), f.p="/_next/" (after minification the property name is still .p),
// each with a double-quoted and a single-quoted variant.
//
// Fixed strings are used to find it rather than a regex: this step has to run for every entry script containing the
// word "webpack", and those are mostly bundles of several MB -- a regex on files of that kind costs tens of
// milliseconds per MB, a fixed-string search is an order of magnitude faster, and the runtime has only these few forms.
var publicPathNeedles = [...]string{`.p="`, `.p='`, `.p = "`, `.p = '`}

// maxPublicPathCandidates is how many ".p=" assignments to look at at most. In a real runtime there is only one such
// assignment; looking at a few more leaves room for another ".p=" mixed into the same bundle, and setting an upper
// bound keeps it from scanning a large file for nothing.
const maxPublicPathCandidates = 8

// maxPublicPathLen is the length cap for the publicPath literal, anything longer is not a path.
const maxPublicPathLen = 200

// isPublicPathByte decides whether a byte can appear in a publicPath literal: a visible character, and not a quote.
func isPublicPathByte(c byte) bool { return c > ' ' && c < 0x7f && c != '"' && c != '\'' }

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// publicPathHit is one "identifier.p = string literal" assignment in a script: the content of the literal and the
// position the ".p=" sits at.
type publicPathHit struct {
	pos int
	lit string
}

// publicPathHits takes the "identifier.p = string literal" assignments out of a script in order of appearance, at most
// maxPublicPathCandidates of them. The literal contains no quotes and no whitespace, and its length is 1 to
// maxPublicPathLen.
func publicPathHits(js string) []publicPathHit {
	var hits []publicPathHit
	for _, nd := range publicPathNeedles {
		quote := nd[len(nd)-1]
		n := 0
		for from := 0; n < maxPublicPathCandidates; {
			i := strings.Index(js[from:], nd)
			if i < 0 {
				break
			}
			pos := from + i
			from = pos + len(nd)
			// What is in front of the dot has to be the last character of an identifier (f.p= , __webpack_require__.p = ),
			// not something that is not a property assignment, such as "x".p= or a .p= at the start of a line.
			if pos == 0 || !isIdentByte(js[pos-1]) {
				continue
			}
			end := from
			for end < len(js) && end-from <= maxPublicPathLen && isPublicPathByte(js[end]) {
				end++
			}
			if end == from || end >= len(js) || js[end] != quote || end-from > maxPublicPathLen {
				continue
			}
			hits = append(hits, publicPathHit{pos, js[from:end]})
			n++
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].pos < hits[j].pos })
	if len(hits) > maxPublicPathCandidates {
		hits = hits[:maxPublicPathCandidates]
	}
	return hits
}

// publicPathLiterals wants only the content of the literals, in order of appearance.
func publicPathLiterals(js string) []string {
	hits := publicPathHits(js)
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.lit
	}
	return out
}

// webpackRuntimeMarkers are the markers the webpack runtime leaves behind itself: an unminified runtime is full of
// __webpack_require__, a chunk-loading runtime has a global webpackChunk<name> (webpack 5) or webpackJsonp
// (webpack 4), and the script loader (webpack 5's __webpack_require__.l) looks for an already inserted <script> by the
// data-webpack attribute. After minification the variable names are all gone, but these few strings are the ones that
// survive; data-webpack is a path left open for builds that customised the global name (output.chunkLoadingGlobal).
//
// Having the word "webpack" alone does not count: it turns up in comments, in a library's doc strings and in other
// people's string constants; only the one that sits close to a ".p=" is the runtime.
var webpackRuntimeMarkers = [...]string{"__webpack_require__", "webpackChunk", "webpackJsonp", "data-webpack"}

// webpackMarkerWindow is how many bytes on each side of the ".p=" assignment to look at for a runtime marker.
//
// Measured on a real Next.js runtime (minified), f.p="/_next/" is only about 0.7KB away from self.webpackChunk_N_E;
// after minification webpack 4 has window.webpackJsonp a few hundred bytes after o.p="/"; in the unminified form
// __webpack_require__.p carries the marker itself. Taking 8KB is more than ten times those distances, which leaves
// room for the modules wedged into the runtime such as the css loader, yet is far smaller than one bundle, enough to
// guard against the case of "the file mentioned webpack somewhere else, and the .p= is another unrelated piece of
// code". Each candidate is scanned over at most 16KB, and there are at most maxPublicPathCandidates candidates.
const webpackMarkerWindow = 8 << 10

// nearWebpackRuntime decides whether there is a webpack runtime marker near pos.
func nearWebpackRuntime(js string, pos int) bool {
	seg := js[max(0, pos-webpackMarkerWindow):min(len(js), pos+webpackMarkerWindow)]
	for _, m := range webpackRuntimeMarkers {
		if strings.Contains(seg, m) {
			return true
		}
	}
	return false
}

// webpackPublicPath reads out the webpack publicPath the script declares for itself and resolves it into an absolute URL.
// When it cannot be read, or we dare not be sure, it returns nil and the caller goes back to the original behaviour of
// resolving against the directory the script sits in.
//
// The chunk file names in the webpack runtime are written relative to publicPath:
// Next.js's f.p="/_next/" plus "static/chunks/2974-xxxx.js". But the runtime script itself lies under
// /_next/static/chunks/, so resolving against the script directory would give
// /_next/static/chunks/static/chunks/2974-xxxx.js, one directory level too many, which is certain to 404.
//
// The conditions for believing it are drawn very tight, better not to recognise it than to recognise it wrongly:
//   - within webpackMarkerWindow bytes on either side of that ".p=" assignment there has to be a webpack runtime marker
//     (__webpack_require__ / webpackChunk / webpackJsonp, see webpackRuntimeMarkers),
//     so that not just any ordinary x.p="/" assignment is taken for the root of the chunks. The word "webpack" merely
//     appearing somewhere else in the file does not count: that way a lib.p="/" in some unrelated library would
//     mis-resolve "js/chunk-7.js" from the directory the script sits in to the site root, where before (without this
//     belief rule) it resolved correctly;
//   - only the absolute forms are accepted (starting with /, including the protocol-relative // form, or starting with
//     http(s)://) and it has to end in a slash: webpack concatenates publicPath and the file name directly, and
//     without the slash the concatenation gives a different name; a relative form is relative to the page rather than
//     to the script, which cannot be determined here.
//
// When the runtime is not recognised it returns nil and the caller goes back to the original behaviour of resolving
// against the directory the script sits in -- which is to say that at worst this threshold only falls back to before
// the change, it is never worse than before the change.
//
// A build whose publicPath is "auto" does not have this literal (the runtime works it out from the script URL as it
// goes), and that case already amounts to the directory the script sits in, so it needs no special handling.
func webpackPublicPath(js string, scriptURL *url.URL) *url.URL {
	// All three markers contain "webpack": if the whole file does not even have the word, there is no need to look for .p= any further (on a large file this step is the cheapest).
	if !strings.Contains(js, "webpack") {
		return nil
	}
	for _, h := range publicPathHits(js) {
		p := h.lit
		if !strings.HasSuffix(p, "/") ||
			!(strings.HasPrefix(p, "/") || strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://")) {
			continue
		}
		if !nearWebpackRuntime(js, h.pos) {
			continue
		}
		ref, err := url.Parse(p)
		if err != nil {
			continue
		}
		abs := scriptURL.ResolveReference(ref)
		abs.RawQuery = ""
		abs.Fragment = ""
		return abs
	}
	return nil
}

// ---------- deep-mining flow ----------

// The quota for deep-mining (lazy chunks and source maps).
//
// A large single-page application can be cut into several hundred chunks, each of them carrying a source map of
// several MB as well.
// Without a quota, the requests of a whole scan round would all be spent downloading scripts, and not one injection
// point would be tested.
//
// It used to be one hard-coded 30, shared by the whole scan round and by all hosts, and it said nothing when it hit
// the cap: in a wildcard scan the hosts that came first ate up all 30 slots, the hosts behind them could not read a
// single chunk, and the user saw no notice of any kind either. Now it is split into three gates, each with a number
// that can be looked up:
//
//	global cap deepBudgetFor    follows the request budget, it is the master gate
//	per-host share deepHostShare makes sure one host cannot eat up everyone else's
//	cumulative size maxDeepBytes gives "there are more slots now" a floor in terms of size
const (
	// minDeepBudget is the lower bound of the global cap, that is, the old hard-coded 30.
	// However small the budget, it is never less than before, so that behaviour under a small budget is word for word
	// the same as before the change.
	minDeepBudget = 30

	// maxDeepBudget is the ceiling on the global cap. Three hundred is already the order of magnitude of one site;
	// more than that is most likely running into endless chunks with hashed file names, and it should stop there.
	maxDeepBudget = 300

	// deepSharePermille is the proportion of the request budget deep-mining may take, written in parts per thousand:
	// two per thousand. The default budget of sixty thousand corresponds to 120, only 0.2% of the budget, and these
	// files are deduplicated by URL and will not be fetched twice.
	deepSharePermille = 2

	// deepHostShare is how many slots a single host gets at most. It takes the old 30:
	// with a single-host scan the behaviour is exactly the same as before, and with a multi-host scan every host can
	// still get at least as much as it used to have to itself (provided the global cap is enough to go round; the
	// default 120 is enough for four hosts).
	deepHostShare = 30

	// maxDeepBytes is the cap on the cumulative size of the deep-mining files.
	//
	// The slots were loosened from 30 to at most 300, and a single response is read up to 8MB (httpx.maxBodyBytes),
	// so in theory two-and-a-bit GB would be downloaded. 256MB was taken: it is not below the old theoretical maximum
	// of 30 x 8MB = 240MB, so any scan that used to be able to fetch everything will not be truncated by it, and it
	// only blocks the extreme sites where every single file runs right up to 8MB.
	// What is counted here is the bytes fetched back, not the bytes kept in memory -- the body is released once it has
	// been mined.
	maxDeepBytes = 256 << 20

	// maxDeepOverTracked is how many entries the list of "the URL that never got its turn" records at most.
	// The list exists only to deduplicate by URL and to report an accurate count; once it is full no new ones are
	// recorded, and the number reported stops at this value -- it is already "very many", and being accurate to the
	// unit is pointless.
	maxDeepOverTracked = 4096
)

// deepBudgetFor works out from the request budget how many deep-mining requests a whole scan round may make at most.
//
// budget <= 0 means there is no budget limit, and then the ceiling value is used (the same way distinctScriptBudget does it).
func deepBudgetFor(budget int) int {
	if budget <= 0 {
		return maxDeepBudget
	}
	n := budget * deepSharePermille / 1000
	if n < minDeepBudget {
		return minDeepBudget
	}
	if n > maxDeepBudget {
		return maxDeepBudget
	}
	return n
}

// maxSourceMapBytes is the size cap for a single source map.
// It holds all of the source code from before bundling, and is usually a good deal bigger than the artifact itself.
const maxSourceMapBytes = 32 << 20

// deepMineResult is the yield from deep-mining one script.
type deepMineResult struct {
	Params    []string
	Paths     []string
	Endpoints []MinedEndpoint
}

// merge folds in the URLs and the endpoints. Parameter names are not folded in here: each source's list is sorted on
// its own, and they have to be taken in turn by rank (mergeRanked); joining them straight end to end would push the
// top name of a later source dozens of places down.
func (r *deepMineResult) merge(o deepMineResult) {
	r.Paths = append(r.Paths, o.Paths...)
	r.Endpoints = append(r.Endpoints, o.Endpoints...)
}

// deepAccount is the detailed account of the deep-mining quota, guarded by c.mu.
type deepAccount struct {
	used   int             // deep-mining requests already let through
	byHost map[string]int  // the share each host has already used up
	over   map[string]bool // URLs that never got their turn because of the quota (deduplicated by URL)
	bytes  int64           // cumulative bytes of deep-mining files already fetched back

	// The URLs that never got their turn are accounted for by "which gate held it up", so that when a cap is hit we can
	// tell the user from it which option to adjust (see CapAdvice).
	// It is recorded once only, the first time a URL enters over, deduplicated by URL in the same way as over; one URL
	// may be held up by two gates at once.
	overGlobal int            // held up by the global quota (adjust --deep-fetches)
	overHost   int            // held up by the per-host share (adjust --deep-per-host)
	overUnion  int            // held up by the global quota or the per-host share (the total that would come back for a global slot once it is loosened)
	overBytes  int            // held up by the cumulative size (no option: maxDeepBytes is the floor set by memory and traffic)
	overByHost map[string]int // how many were held up by the share for each host, used to work out the suggested per-host share; at most maxDeepOverTracked entries
}

// maxOverByHost is how many the host that had the most held up by the per-host share had held up.
func (a *deepAccount) maxOverByHost() int {
	m := 0
	for _, n := range a.overByHost {
		if n > m {
			m = n
		}
	}
	return m
}

// deepHostKey is the host name the share is recorded under. With the port: different ports on the same IP are
// different sites.
func deepHostKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// takeDeep applies for one deep-mining request quota. The same URL is let through only once.
//
// If any one of the gates is shut it refuses: the global cap used up, this host's share used up, the cumulative size
// at its ceiling. A refused URL is recorded in the list of "never got its turn" (deduplicated by URL) and reported
// truthfully when the scan ends -- coverage being cut without the user knowing it is worse than small coverage itself.
func (c *Crawler) takeDeep(rawURL string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deepDone[rawURL] {
		return false
	}
	a := &c.deepAcct
	host := deepHostKey(rawURL)
	used := a.byHost[host]
	globalFull, hostFull, bytesFull := c.deepBudget <= 0, used >= c.effDeepPerHost(), a.bytes >= maxDeepBytes
	if globalFull || hostFull || bytesFull {
		if a.over == nil {
			a.over = map[string]bool{}
		}
		if len(a.over) < maxDeepOverTracked {
			if !a.over[rawURL] { // first time it never got its turn: account for it by gate (bookkeeping only, it does not affect whether it is let through)
				if globalFull {
					a.overGlobal++
				}
				if hostFull {
					a.overHost++
					if a.overByHost == nil {
						a.overByHost = map[string]int{}
					}
					a.overByHost[host]++
				}
				if globalFull || hostFull {
					a.overUnion++
				}
				if bytesFull {
					a.overBytes++
				}
			}
			a.over[rawURL] = true
		}
		return false
	}
	if a.byHost == nil {
		a.byHost = map[string]int{}
	}
	c.deepDone[rawURL] = true
	c.deepBudget--
	a.used++
	a.byHost[host]++
	return true
}

// noteDeepBytes records the bytes one deep-mining request fetched back, for the maxDeepBytes gate to use.
func (c *Crawler) noteDeepBytes(n int) {
	c.mu.Lock()
	c.deepAcct.bytes += int64(n)
	c.mu.Unlock()
}

// DeepBudget returns the deep-mining usage, for truthful reporting when the scan ends.
//
// overQuota is the number of chunks and source maps that never got their turn to be fetched back because of the quota
// (the global cap, the host share or the cumulative size);
// it may include candidate URLs that never existed in the first place, so it is an upper bound.
// hostShare is a single host's share (deepHostShare). The global cap is worked out from the budget, and the default 120
// is only enough for four hosts at full share: when one host comes after another, once the earlier ones have eaten it
// up there is none left for the later ones -- the ones that never got their turn are counted into overQuota and
// reported truthfully, rather than quietly dropped.
func (c *Crawler) DeepBudget() (used, overQuota, limit, hostShare int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deepAcct.used, len(c.deepAcct.over), c.effDeepLimit(), c.effDeepPerHost()
}

// deepMine does the deep-mining on a script that has already been fetched: restoring the source map, fetching the lazy
// chunks back.
//
// depth 0 means this is an entry script referenced directly by the page, and both the source map and the chunks are
// followed; depth 1 means this is a chunk, and only its own source map is followed, with no further expansion --
// chunks often reference one another, and without a boundary it would go round in circles until the whole chunk graph
// had been walked.
func (c *Crawler) deepMine(ctx context.Context, scriptURL, js string, depth int) deepMineResult {
	var out deepMineResult
	u, err := url.Parse(scriptURL)
	if err != nil {
		return out
	}
	// The parameter names mined from each source (the source map, each chunk) each form their own sorted list,
	// and at the end they are folded into one by rank.
	var paramLists [][]string
	finish := func() deepMineResult {
		out.Params = mergeRanked(paramLists...)
		return out
	}

	// 1. The front-end route table. A single-page application's entry points are all here, and nothing on the page links to them.
	out.Paths = append(out.Paths, MineRoutes(js)...)

	// 2. source map: get the text from before bundling; mining the original text is far cleaner than mining the minified artifact.
	if smRef := SourceMapURL(js); smRef != "" {
		if ref, e := url.Parse(smRef); e == nil {
			abs := u.ResolveReference(ref).String()
			// The IsDangerous gate must not be missed here: the download of the script body itself has a gate, while the
			// downloads derived from the script's own text (the source map reference, the lazy chunk URLs) used to have
			// none -- a sourceMappingURL pointing at a URL such as /logout was enough to make the scanner really GET it.
			if c.cfg.InScope(abs) && !c.cfg.IsDangerous(abs) && c.takeDeep(abs) {
				if resp, e := c.cli.Do(ctx, newRequest(http.MethodGet, abs)); e == nil {
					c.noteDeepBytes(len(resp.Body))
					if !resp.Blocked && resp.Status < 400 && len(resp.Body) <= maxSourceMapBytes {
						if _, content := MineSourceMap(resp.Body); content != "" {
							c.Log("source map restored %s (%d bytes of original source code)", shortenURL(abs), len(content))
							paramLists = append(paramLists, MineParamNames(content))
							out.Paths = append(out.Paths, MinePaths(content)...)
							out.Paths = append(out.Paths, MineRoutes(content)...)
							out.Endpoints = append(out.Endpoints, MineEndpoints(content)...)
							out.Paths = append(out.Paths, MineAbsURLs(content)...)
							out.Endpoints = append(out.Endpoints, MineAbsEndpoints(content)...)
						}
					}
				}
			}
		}
	}

	// 3. Lazy chunks: the home page loads only the entry one, all the other routes and API calls are in the chunks.
	if depth > 0 {
		return finish()
	}
	for _, chunk := range MineChunkURLs(js, u) {
		if ctx.Err() != nil {
			break
		}
		// Same as above: the chunk URLs are mined out of the script's own text, so they have to pass the destructive-endpoint gate just the same.
		if !c.cfg.InScope(chunk) || c.cfg.IsDangerous(chunk) || !c.takeDeep(chunk) {
			continue
		}
		resp, e := c.cli.Do(ctx, newRequest(http.MethodGet, chunk))
		if e != nil {
			continue
		}
		c.noteDeepBytes(len(resp.Body))
		if resp.Blocked || resp.Status >= 400 || len(resp.Body) > maxScriptBytes {
			continue
		}
		body := resp.Text()
		paramLists = append(paramLists, MineParamNames(body))
		out.Paths = append(out.Paths, MinePaths(body)...)
		out.Endpoints = append(out.Endpoints, MineEndpoints(body)...)
		out.Paths = append(out.Paths, MineAbsURLs(body)...)
		out.Endpoints = append(out.Endpoints, MineAbsEndpoints(body)...)
		sub := c.deepMine(ctx, chunk, body, depth+1)
		paramLists = append(paramLists, sub.Params)
		out.merge(sub)
	}
	return finish()
}
