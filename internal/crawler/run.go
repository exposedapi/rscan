package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/report"
)

// Request headers worth trying for injection. These headers are often printed verbatim on error pages and log-reflection pages.
var injectableHeaders = []string{"Referer", "User-Agent", "X-Forwarded-For"}

// RenderRequest is one request the page actually sent while it was running.
type RenderRequest struct {
	Method string
	URL    string
	Type   string
}

// RenderResult is the product of one render.
type RenderResult struct {
	Links    []string
	Requests []RenderRequest
}

// Renderer really runs the page and returns the links after rendering and the network requests sent in the meantime.
// It is implemented by a headless browser; the crawler itself does not depend on the browser package.
type Renderer interface {
	Render(ctx context.Context, rawURL string) (RenderResult, error)
}

// Crawler is responsible for crawling the site and producing injection points.
type Crawler struct {
	cfg *config.Config
	cli *httpx.Client
	Log func(format string, args ...any)
	// Progress is called back once per page crawled, to give the user live feedback.
	//
	// The crawl stage can run for several minutes: many seeds, and every page still has to be rendered. Without page-by-page
	// feedback, the user would see a single line "crawling the site..." hanging there, with no way to tell work from a hang.
	Progress func(done, queued int, url, note string)

	// OnPoints is called back immediately when a new injection point is found.
	//
	// With it, detection no longer has to wait for the whole crawl round to end -- a large site takes tens of minutes to crawl,
	// and waiting idly means throwing away all of that time. The callback runs synchronously on the crawl goroutine,
	// so the receiver must not do anything slow inside it, it should only hand the things on.
	OnPoints func([]*model.InjectionPoint)
	// Renderer may be nil. When it is not nil, every page is handed to the browser to be rendered once.
	Renderer Renderer
	// NoFingerprint, when true, does no technology identification and does not probe known entries either.
	NoFingerprint bool
	// MaxPassiveEndpoints limits how many endpoints are adopted from the archives, 0 means use the default value.
	MaxPassiveEndpoints int
	// MaxPagesPerHost limits how many pages at most are crawled on a single host, 0 means unlimited.
	//
	// Under a wildcard scan this cap is a must: dozens of hosts share one global page budget,
	// and any one content site among them can eat the whole budget, leaving the remaining hosts without even a home page.
	MaxPagesPerHost int

	mu      sync.Mutex
	seenURL map[string]bool // crawl dedup, the key is sessionKey(URL): with no session token it is the URL itself
	// deadVariant remembers the specific variant that "carried a session token and failed to be crawled (an error or a status code >= 400)".
	//
	// Such a failure should not burn the sessionKey slot for nothing: a stale token (common in archives and in fed seeds) arrives first and fails,
	// and the one valid token that is linked from the correct session afterwards should not be shut out. While the slot is released, the failing variant is recorded,
	// so that the same dead link is not refetched over and over. Bounded: once it is full nothing is released any more (falling back to "first come, first served").
	deadVariant map[string]bool
	seenSig     map[string]bool // endpoint signature dedup
	points      []*model.InjectionPoint
	pages       []string
	// seenParam dedups injection points by "method + path + location + parameter name"
	seenParam map[string]bool
	// crawlSig records how many instances of each endpoint have already been crawled
	crawlSig map[string]int
	// hostPages records how many pages have already been crawled on each host
	hostPages map[string]int
	// techs records the technologies identified and the evidence for the verdict
	techs map[string]string
	// techHosts records whether a "technology|host" pair has already registered the known entries of that product, see noteTech.
	techHosts map[string]bool
	// jsParams records, per page, the candidate parameter names mined out of the scripts
	jsParams map[string][]string
	// jsMessages records the message event handlers installed on each page
	jsMessages map[string][]MessageHandler
	// jsGadgets records the dangerous data flows mined out of the scripts, grouped by page.
	//
	// These are the link in the chain that turns prototype pollution from a primitive into arbitrary code execution. See jssink.go for the details.
	jsGadgets map[string][]GadgetRead

	// pendingSeeds are the seeds that arrived only after the crawl had started.
	//
	// Querying the historical archives takes a few minutes; it used to be run blocking, before the crawl --
	// on a large target that meant two or three minutes of a blank screen at the start, without a single line of progress.
	// Now the two things run at the same time, and the URLs coming back from the archives
	// are inserted into the crawl queue from here.
	pendingSeeds []string
	// pathShapeSeen records how many instances of each path shape have been tested
	pathShapeSeen map[string]map[string]bool
	// passiveDropped is how many archive endpoints were dropped because of the quota, passiveLimit is the quota at that time.
	passiveDropped int
	passiveLimit   int
	// seedGate being closed means no new seed will be sent in any more.
	//
	// After the main loop ends (the queue is empty, or the levels are used up), Run still has to wait for this gate in crawlLateSeeds:
	// while the gate is still open it waits for seeds, otherwise the crawl would end before the archives came back and those URLs would have been queried for nothing.
	// nil means there is no external seed source, and the crawl finishes as soon as the main loop ends.
	seedGate <-chan struct{}
	// scriptMined caches the mining results by script URL. The dozens of pages of a site usually reference the same
	// batch of bundles; without the cache, downloading scripts alone could exhaust the request budget.
	scriptMined map[string][]string

	// The global quota for script fetches. See scriptbudget.go for the details --
	// in short: the gate has to look at how large the budget is, rather than gating on a number unrelated to the budget such as "eight per page".
	scriptFetched int
	scriptLimit   int
	// Scripts that were not read are kept in two separate ledgers, because the reasons differ and so does what the user should do about them.
	//
	// Merging them into one number would make it say things like "1 script was not read because of the quota, cap 600" --
	// with a cap of six hundred and only twenty-odd scripts it is simply impossible to hit the quota, and the real reason is that they could not be fetched.
	// A self-contradictory hint is worse than no hint at all: it sends a person off to adjust a knob that was never the thing holding them up.
	scriptOverQuota map[string]bool // the quota ran out, it never got its turn
	scriptUnread    map[string]bool // tried to the end and still could not be fetched
	// scriptFails records how many times each script has failed, used to limit retries.
	scriptFails map[string]int

	// slotValues records which distinct values have been seen at each "parent path + segment position",
	// used to recognise the placeholder segments in a route and fold the templated paths into one shape.
	slotValues map[string]map[string]bool

	// cappedPages is the number of URLs that were not crawled because of the page cap.
	cappedPages int
	// cappedDepth is the number of URLs that were not expanded because of the depth cap.
	cappedDepth int
	// cappedByHost records how many URLs each host crawled less because of the per-host page cap.
	//
	// This gate used to be silent -- under a wildcard scan it blocks earlier than the global page cap does,
	// while raising "Max pages" has no effect on it at all, and no hint was shown either.
	cappedByHost map[string]int
	// lateCapped is the number of late seeds (and their descendants) that were not crawled because of two gates:
	// the page budget for late seeds, and the per-host page cap. See crawlLateSeeds for the details.
	lateCapped int
	// facetSkipped is the number of URLs the facet-navigation gate blocked and did not queue for crawling.
	// The parameters on those URLs are still registered as injection points; all that is lost is crawling the same template again.
	facetSkipped int
	// routeCollapsed is the number of URLs in value-routed URLs (the ?page=X kind) that were still folded and not crawled
	// because of "at most eight distinct values per parameter name per path".
	routeCollapsed int
	// facet records which query parameter names have been seen at each (host, path shape), and how many extra slots were used.
	facet map[string]*facetState
	// routeVals records, at each (host, path shape, route parameter name), the values that have each already become part of a signature.
	routeVals map[string]map[string]bool
	// routeCombos records, at each (host, path shape), the route value combinations that have each already become a signature.
	routeCombos map[string]map[string]bool
	// routedUnder records how many route pages have already been let through under each original signature (without the route values appended).
	// Only URLs with a verb-like value are charged: they are folded by the original signature, and the part of those original three slots
	// taken by route pages must not be handed back to them, otherwise more verb-like pages would be crawled than before. At most routeMaxKeys entries.
	routedUnder map[string]int

	// deepDone records the script URLs and source map URLs that have already been deep-mined, to avoid fetching them twice.
	deepDone map[string]bool
	// deepBudget is how many requests this scan can still spend on deep-mining.
	//
	// Chunks and source maps easily run to dozens of files of several MB each; without a global budget
	// one large single-page application could spend the requests of the whole scan round on downloading scripts.
	deepBudget int
	deepAcct   deepAccount // the per-host share, the URLs that never got their turn, the cumulative volume, see jsdeep.go for the details
	// caps holds the effective values of the five adjustable caps (deep-mining quota, robots/sitemap entry counts), the zero value = all defaults, see capopts.go.
	caps capState

	// swBudget is how many requests this scan can still spend on service workers.
	//
	// It gets its own budget rather than sharing deepBudget -- if they shared, an application
	// split into hundreds of chunks would eat the allowance first and the service worker would never get its turn. And that precache manifest
	// is exactly the single most valuable file in a single-page application, worth keeping a few slots aside for.
	swBudget int
	swDone   map[string]bool

	// wk is the trade-off ledger for robots.txt and sitemap entries, see wellknown.go.
	wk WellKnownStats

	// dom is the registry of finished pages for parallel DOM mode, off by default, see domfeed.go.
	dom domFeed

	// [hook wellknown.go] wkLive remembers the crawl results of the discovered hosts themselves at level 0 (only has a value at level 0).
	wkLive liveSlot

	// ledger is the crawl ledger (entry landing, crawl health, where the URLs went, render ledger), see ledger.go.
	// It only counts; it takes no part in any decision to crawl or not to crawl.
	ledger Ledger

	// SkipOffsiteStubRender, when true, no longer hands a stub that is "3xx with Location out of scope" to the browser to render.
	//
	// Off by default: this stub has no content, and rendering it in the browser only follows it all the way off-site (single sign-on, off-site domains),
	// but a chain that goes off-site and then comes back on-site (a consent page, a regional redirect) is one only the browser can walk, and with rendering off
	// the page after coming back cannot be seen -- under the "must not be a negative optimisation" constraint there is no way to prove this will never happen, so the decision is not made for the user.
	// The number of such stubs that were rendered is recorded in the render ledger (StubRenders); to turn it off, set this to true after constructing the crawler.
	// Right now neither the command line nor the web version has any switch to set it, so all existing scan behaviour is exactly identical to before the change;
	// whether to offer this switch (trading browser time for the rendering of off-site redirect stubs) is for the product side to decide.
	SkipOffsiteStubRender bool

	// variants remembers the token-carrying variant that is "holding the sessionKey slot, already queued for crawling, not crawled yet" (the claimant),
	// plus another variant that arrived later under the same key (the spare, at most one). See variantSlot.
	variants map[string]variantSlot
}

// New constructs the crawler.
func New(cfg *config.Config, cli *httpx.Client) *Crawler {
	return &Crawler{
		cfg:          cfg,
		cli:          cli,
		Log:          func(string, ...any) {},
		seenURL:      map[string]bool{},
		seenSig:      map[string]bool{},
		seenParam:    map[string]bool{},
		crawlSig:     map[string]int{},
		hostPages:    map[string]int{},
		cappedByHost: map[string]int{},
		facet:        map[string]*facetState{},
		routeVals:    map[string]map[string]bool{},
		routeCombos:  map[string]map[string]bool{},
		routedUnder:  map[string]int{},
		techs:        map[string]string{},
		jsParams:     map[string][]string{},
		jsMessages:   map[string][]MessageHandler{},
		jsGadgets:    map[string][]GadgetRead{},
		scriptMined:  map[string][]string{},
		slotValues:   map[string]map[string]bool{},
		deepDone:     map[string]bool{},
		deepBudget:   deepBudgetFor(cfg.MaxRequests),
		swBudget:     maxServiceWorkers,
		swDone:       map[string]bool{},
	}
}

// Pages returns the page URLs that were crawled successfully; the second stage of stored detection walks them again.
func (c *Crawler) Pages() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.pages...)
}

// Endpoints returns how many distinct endpoints were identified.
func (c *Crawler) Endpoints() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seenSig)
}

// ScriptParams returns, per page, the candidate parameter names mined out of the front-end scripts.
// These parameters often exist only in the JS and cannot be seen in forms or links at all.
func (c *Crawler) ScriptParams() map[string][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]string, len(c.jsParams))
	for k, v := range c.jsParams {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// admitSeeds puts a batch of URLs through the scope gate and the dedup, and returns the ones that can be queued.
//
// The starting seeds and the seeds that arrive mid-crawl take the same path: the gate is written only once, so
// "a seed on some path bypassed the scope check" cannot happen.
func (c *Crawler) admitSeeds(urls []string) []string {
	if len(urls) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, u := range urls {
		n := normalizeURL(u)
		// Dedup by sessionKey: when the same page comes back with a different session token only the first one is let through, and what is let through is still the URL as it was.
		key := sessionKey(n)
		// Failing any one of the three gates means it is not accepted (equivalent to the merged check as it used to be); splitting it up is only so that the reason can be recorded in the ledger.
		if !c.cfg.InScope(n) {
			c.ledger.noteRejected(c.cfg, n)
			continue
		}
		if c.cfg.IsDangerous(n) {
			c.ledger.noteDangerous(n, c.cfg.DangerousKeyword(n))
			continue
		}
		if c.deadVariant[n] {
			continue
		}
		if c.seenURL[key] {
			c.parkSpare(key, n) // same as collect: when the slot is taken, keep one spare
			continue
		}
		c.seenURL[key] = true
		c.trackVariant(key, n)
		out = append(out, n)
	}
	return out
}

// PassiveCapped returns how many archive endpoints the quota dropped, and the quota at that time.
//
// Used by the truncation summary at the end: in practice this cap is the single biggest loss of coverage,
// and without pointing it out separately the user would not know they only scanned a third of the target.
func (c *Crawler) PassiveCapped() (dropped, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.passiveDropped, c.passiveLimit
}

// SetSeedGate tells the crawler that external seeds will still be sent in.
//
// Before the gate closes, the crawl has to wait a little even when the queue is empty and the levels are used up --
// an archive query is far slower than the crawl, and without waiting, the archive URLs on a large site would not be back before the crawl ended.
func (c *Crawler) SetSeedGate(gate <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seedGate = gate
}

// AddSeeds appends seeds while the crawl is in progress. The scope filtering is all done when they are taken.
func (c *Crawler) AddSeeds(urls []string) {
	if len(urls) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendingSeeds = append(c.pendingSeeds, urls...)
}

// takePendingSeeds takes away and clears the pending seeds.
func (c *Crawler) takePendingSeeds() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.pendingSeeds
	c.pendingSeeds = nil
	return out
}

func (c *Crawler) hasPendingSeeds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pendingSeeds) > 0
}

// awaitSeeds waits a little when the crawl has nothing left to crawl but external seeds may still arrive.
//
// Returning true means new seeds did arrive and the crawl can continue; false means there will be no more.
// This wait should not take up a level of depth -- a late seed and the starting target are entries on the same footing.
func (c *Crawler) awaitSeeds(ctx context.Context) bool {
	c.mu.Lock()
	gate := c.seedGate
	c.mu.Unlock()
	if gate == nil {
		return false
	}
	for {
		if c.hasPendingSeeds() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-gate:
			// The gate is closed, take one last look at whether something was just put in
			return c.hasPendingSeeds()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// MessageHandlers returns the message event handlers installed on each page.
//
// This is the map of that cross-window communication entry point. Taint tracking can only tell you "did the message I sent flow somewhere dangerous",
// while a real handler usually demands a specific message structure, a generic probe cannot get into that branch, and so nothing gets tested at all.
// Listing the handlers themselves at least lets a person know this entry point exists, whether it checks the origin, and which fields it reads.
// GadgetReads returns the dangerous data flows mined out of the scripts of each page.
//
// It is only worth reporting when this host really can be prototype-polluted -- the verdict is made on the scanner's side,
// and the crawler's side is only responsible for handing over what it mined, faithfully.
func (c *Crawler) GadgetReads() map[string][]GadgetRead {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]GadgetRead, len(c.jsGadgets))
	for k, v := range c.jsGadgets {
		out[k] = append([]GadgetRead(nil), v...)
	}
	return out
}

func (c *Crawler) MessageHandlers() map[string][]MessageHandler {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string][]MessageHandler, len(c.jsMessages))
	for k, v := range c.jsMessages {
		out[k] = append([]MessageHandler(nil), v...)
	}
	return out
}

// Points returns the injection points that have been found.
func (c *Crawler) Points() []*model.InjectionPoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*model.InjectionPoint(nil), c.points...)
}

// takeSignature claims an endpoint once and for all; returning true means it had not been seen before.
func (c *Crawler) takeSignature(sig string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenSig[sig] {
		return false
	}
	c.seenSig[sig] = true
	return true
}

// takeParam claims one "endpoint + parameter" once and for all; returning true means it had not been seen before.
func (c *Crawler) takeParam(method, rawURL string, loc model.ParamLocation, name string) bool {
	u, err := url.Parse(rawURL)
	path := rawURL
	host := ""
	if err == nil {
		// Token values do not go into the key: for form submission URLs and redirect landings that get a new token on every page, the same parameter is registered only once.
		path = digitsToPlaceholder(sessionKey(u.Path))
		// The hostname is case-insensitive: the same convention as normalizeURL, so uppercase forms passed in from elsewhere (redirect landings, absolute URLs inside scripts) do not start a second copy.
		host = strings.ToLower(u.Host)
	}
	key := strings.ToUpper(method) + " " + host + path + " " + string(loc) + ":" + name

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seenParam[key] {
		return false
	}
	c.seenParam[key] = true
	return true
}

// addPointsForRequest generates an injection point for every parameter on a request.
//
// The dedup is done per parameter by "method + normalised path + location + parameter name", not per whole endpoint.
//
// Dedup by endpoint is wrong: an endpoint signature contains all the parameter names, so ?a=1 and ?a=1&b=2 count as two endpoints
// and parameter a gets registered twice. In archive data the same path often has dozens of parameter combinations;
// in practice one site swelled to over five thousand injection points this way, more than nine tenths of which were repeats of the same batch of parameters.
// And testing the q of /search is one single thing; whether there are other parameters beside it does not change that.
func (c *Crawler) addPointsForRequest(r *model.Request, loc model.ParamLocation) {
	names := paramNamesOf(r)
	if len(names) == 0 {
		return
	}
	// The endpoint signature is still registered, it is what counts "how many distinct endpoints were found"
	c.takeSignature(endpointSignature(r.Method, r.URL, names))

	// A read-only scan stops here for anything that is not a plain read. The probe string itself is
	// harmless, but sending it means the form was submitted: a comment posted, a contact request
	// filed, an order placed. The endpoint is still counted as discovered just above -- it was
	// found, it simply was not touched -- and the ledger says how many were passed over, so the
	// report can point at --test-post.
	if c.cfg.ReadOnly && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		c.ledger.noteReadOnly(r.Method + " " + r.URL)
		return
	}

	var added []*model.InjectionPoint
	for name, vals := range r.Params {
		if c.cfg.SkipParam(name) {
			continue
		}
		if !c.takeParam(r.Method, r.URL, loc, name) {
			continue
		}
		orig := ""
		if len(vals) > 0 {
			orig = vals[0]
		}
		added = append(added, &model.InjectionPoint{
			Base:     r,
			Location: loc,
			Name:     name,
			Original: orig,
		})
	}

	// Request header injection points only need to be hung on the endpoint once
	if c.cfg.TestHeaders {
		for _, h := range injectableHeaders {
			// A header the user pinned (--user-agent, or -H) is never probed: the probe would
			// replace its value, and that one request would then go out without the value a bug
			// bounty program requires on every request.
			if c.cfg.PinnedHeader(h) {
				continue
			}
			if !c.takeParam(r.Method, r.URL, model.LocHeader, h) {
				continue
			}
			added = append(added, &model.InjectionPoint{
				Base:     r,
				Location: model.LocHeader,
				Name:     h,
				Original: "",
			})
		}
	}

	if len(added) == 0 {
		return
	}
	c.mu.Lock()
	c.points = append(c.points, added...)
	c.mu.Unlock()
	if c.OnPoints != nil {
		c.OnPoints(added)
	}
}

// pointsFromURL turns the query parameters on a URL into injection points.
func (c *Crawler) pointsFromURL(rawURL string) {
	// The scope and destructive checks are done once more here. The caller has already filtered, but once an injection point
	// is generated it will be requested dozens of times over, and a miss at this position has worse consequences than anywhere else.
	if !c.cfg.InScope(rawURL) || c.cfg.IsDangerous(rawURL) {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	// u is a pointer, the query string must be taken out before it is cleared, otherwise what is read below is empty.
	// This was stepped on once: with the clearing put first, query-type injection points get swallowed wholesale.
	q := u.Query()
	base := *u
	base.RawQuery = ""
	bare := newRequest(http.MethodGet, base.String())

	// A path segment is itself controllable input, regardless of whether there are query parameters.
	// A purely static site without a single parameter can still reflect the path in a breadcrumb or on a 404 page.
	c.addPathPoints(bare)

	if len(q) == 0 {
		return
	}
	r := newRequest(http.MethodGet, base.String())
	for k, v := range q {
		r.Params[k] = append([]string(nil), v...)
	}
	c.addPointsForRequest(r, model.LocQuery)
}

// addPathPoints generates injection points for the path segments of a URL.
//
// The dedup goes through takeParam just like the parameters: the normalised path + the segment name. That way /user/123 and
// /user/456 are registered only once -- behind them is the same piece of routing code.
func (c *Crawler) addPathPoints(r *model.Request) {
	if !c.cfg.TestPath {
		return
	}
	// The dedup is by "path shape", not by the concrete path. Behind /blog/articleA and /blog/articleB
	// is the same handler; testing them article by article is doing the same thing over and over, and it would eat the request budget.
	added := c.pathPointsFor(r)
	if len(added) == 0 {
		return
	}
	c.mu.Lock()
	c.points = append(c.points, added...)
	c.mu.Unlock()
	if c.OnPoints != nil {
		c.OnPoints(added)
	}
}

// pointsFromForm turns one form into injection points.
func (c *Crawler) pointsFromForm(f *Form) {
	if f.Action == "" || !c.cfg.InScope(f.Action) || c.cfg.IsDangerous(f.Action) {
		return
	}
	r := newRequest(f.Method, f.Action)
	loc := model.LocForm

	if f.Method == http.MethodGet {
		// The fields of a GET form end up in the query string
		u, err := url.Parse(f.Action)
		if err != nil {
			return
		}
		for k, v := range u.Query() {
			r.Params[k] = append([]string(nil), v...)
		}
		u.RawQuery = ""
		r.URL = u.String()
		r.BodyKind = model.BodyNone
		loc = model.LocQuery
	} else {
		if f.Enctype == "multipart/form-data" {
			r.BodyKind = model.BodyMultipart
			loc = model.LocMulti
		} else {
			r.BodyKind = model.BodyForm
		}
	}

	for _, name := range f.Order {
		r.Params[name] = []string{f.Fields[name]}
	}
	c.addPointsForRequest(r, loc)
}

// maxDeadVariants is how many entries deadVariant records at most. One entry is one concrete URL that failed, and a few thousand entries already means
// "every session token on the whole site is broken"; recording more than that only takes memory. Once it is full, slots are no longer released and the behaviour falls back to first come, first served.
const maxDeadVariants = 4096

// maxVariantSlots is how many keys variants records at the same time at most.
//
// A key only exists while "the claimant is queued for crawling and not crawled yet", and is deleted as soon as it is crawled (successfully, or after the failure once the spare is crawled too),
// so normally there are only as many as the token-carrying URLs in one level of the queue. Four thousand is enough to hold the token-carrying pages in one level; in a level wider than that
// the later keys get no spare slot and the behaviour falls back to first come, first served -- only the optimisation is lost, not the coverage, and the memory has a hard cap too.
const maxVariantSlots = 4096

// variantSlot is the two variants on one sessionKey slot: the claimant, and at most one spare.
//
// When the same page appears twice in one batch carrying different tokens (one stale, one valid), only the first one is let through,
// and the valid one that arrived later is shut out -- and if the first one is the stale token, what is crawled is a 403, and the whole private area is lost.
// Before the change every variant was crawled once each, so nothing was lost. The spare puts that back without putting the amplification back:
//   - The spare is only crawled after the claimant fails to be crawled (an error, being blocked, a status code >= 400); if the claimant succeeds it is not crawled,
//     so on a site where the token changes on every link and the pages are all fine, the request count is exactly the same as without the spare;
//   - Only one spare is kept per key, and once it steps in, a further failure is not followed any deeper (the key is released with it, so a new variant in a later level can still get in);
//     on a site where the token changes on every link and the pages are all 404, each key crawls at most one extra time per level.
//
// The cost is that when the same page appears in one batch in three or more variants, only the first two have a chance (from the third on they are shut out, just like the
// first come, first served of before the change). That is what the upper bound buys: if two spares were kept, each key could crawl two extra times per level.
type variantSlot struct {
	claimant string // the variant holding the slot, it is the one used for crawling and registration
	spare    string // another variant that arrived later; empty means there is none
}

// trackVariant creates a holding record for a token-carrying URL that has just been let through (already queued for crawling). The caller must hold c.mu.
// URLs without a token (the key is the URL itself) are not recorded: they have no "other variant".
func (c *Crawler) trackVariant(key, l string) {
	if key == l || len(c.variants) >= maxVariantSlots {
		return
	}
	if c.variants == nil {
		c.variants = map[string]variantSlot{}
	}
	c.variants[key] = variantSlot{claimant: l}
}

// parkSpare keeps a URL whose "slot is already taken and which differs only in the token" as a spare. The caller must hold c.mu.
// Only the first one is kept; one that is the same variant as the claimant, or as an existing spare, does not count.
func (c *Crawler) parkSpare(key, l string) {
	if len(c.variants) == 0 || key == l {
		return
	}
	slot, ok := c.variants[key]
	if !ok || slot.spare != "" || slot.claimant == l {
		return
	}
	slot.spare = l
	c.variants[key] = slot
}

// settleSessionKey clears the holding record of a token-carrying URL after it has been crawled successfully (the spare is void with it).
// The slot itself is still held: of the other variants arriving later, only the first one is let through.
func (c *Crawler) settleSessionKey(target string) {
	key := sessionKey(target)
	if key == target {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot, ok := c.variants[key]; ok && slot.claimant == target {
		delete(c.variants, key)
	}
}

// releaseSessionKey releases the dedup slot a session-token-carrying URL was holding after it failed to be crawled, see deadVariant.
// For a URL without a token (the key is the URL itself) it does nothing.
//
// When there is a spare, the slot is not released but handed over: the spare becomes the new claimant, is returned, and the caller crawls it at once
// (the claimant failed to be crawled, so the spare is this page's other chance). Without a spare it is as before: the slot is released and the failing variant is recorded in deadVariant.
func (c *Crawler) releaseSessionKey(target string) (spare string) {
	key := sessionKey(target)
	if key == target {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, tracked := c.variants[key]
	if tracked && slot.claimant != target {
		// The slot now belongs to another variant (the claimant has not finished being crawled): this failure has nothing to do with it, and it is not this one's slot to release.
		// The normal flow never reaches here -- for one key only one claimant is being crawled at any one moment -- this is a fallback, so that someone else's slot is not deleted by mistake.
		return ""
	}
	released := false
	if len(c.deadVariant) < maxDeadVariants {
		if c.deadVariant == nil {
			c.deadVariant = map[string]bool{}
		}
		c.deadVariant[target] = true
		released = true
	}
	if tracked && slot.spare != "" {
		// The hand-over is not governed by maxDeadVariants: the spare has its own cap (maxVariantSlots), and the slot has not been released.
		c.variants[key] = variantSlot{claimant: slot.spare}
		return slot.spare
	}
	if tracked {
		delete(c.variants, key)
	}
	if released {
		delete(c.seenURL, key)
	}
	return ""
}

// pagesFull judges whether the page cap has already been used up.
func (c *Crawler) pagesFull() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pages) >= c.cfg.MaxPages
}

// fetchOne crawls a single page and extracts the information in it, returning the links found on the page.
//
// When a token-carrying variant fails to be crawled and there is a spare variant, the spare is crawled right after it (same level, same slot, and it does not go through collect's gates:
// it is standing in for the claimant, and the claimant's various slots have already been charged).
// At most once: if the spare fails too it is not followed any deeper.
//
// The spare does not go through collect, but it is one extra fetch: the per-host page cap (MaxPagesPerHost) has to be checked by the spare itself here
// and charged by itself, see takeSpareHostSlot.
func (c *Crawler) fetchOne(ctx context.Context, target string) []string {
	links, spare := c.fetchPage(ctx, target)
	if spare == "" || ctx.Err() != nil || c.pagesFull() || !c.takeSpareHostSlot(spare) {
		return links
	}
	more, _ := c.fetchPage(ctx, spare)
	return append(links, more...)
}

// rateLimitedNote adds a line of explanation after the progress text for a page fetch the target rate limited (in every other case it is an empty string and the progress text does not change by a single character).
func rateLimitedNote(resp *httpx.Response) string {
	if resp != nil && resp.RateLimited {
		return " (the target is rate limiting, no real content for this page)"
	}
	return ""
}

// takeSpareHostSlot takes a slot in the per-host page cap for the spare fetch, and returns false when the slots are used up (the spare is then not crawled).
//
// The claimant has already been charged once in collect, and the spare is one more fetch after the claimant failed; without charging it, a host where
// "every token-carrying page fails" would crawl twice per key, and the pages crawled would be twice the cap (before the change every variant was crawled once each and took a slot each,
// so the cap held). The check and the charge are done inside the same lock: when several spares come at once in one level, only the remaining few slots are handed out.
// When no cap is set (MaxPagesPerHost is 0) hostPages is not recorded in the first place, so nothing is done and the spare is crawled as usual.
func (c *Crawler) takeSpareHostSlot(spare string) bool {
	if c.MaxPagesPerHost <= 0 {
		return true
	}
	h := hostOfURL(spare)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostPages[h] >= c.MaxPagesPerHost {
		// A spare that was not crawled is also a URL the cap blocked: count it in, otherwise a host where "only the spare was blocked" would not show as having hit the cap in the summary.
		c.cappedByHost[h]++
		return false
	}
	c.hostPages[h]++
	return true
}

// fetchPage crawls one page. The second return value is the spare variant handed over after the claimant failed to be crawled, or empty if there is none.
func (c *Crawler) fetchPage(ctx context.Context, target string) ([]string, string) {
	var spare string
	req := newRequest(http.MethodGet, target)
	resp, err := c.cli.Do(ctx, req)
	c.noteOriginFetch(target, err) // [hook wellknown.go] the liveness clue for a discovered host (only recorded at level 0)
	// Crawl ledger: failure reason / status bucket / entry landing; offsite is the off-site host a 3xx stub points at (empty if there is none).
	offsite := c.noteFetch(ctx, target, resp, err)
	if err != nil {
		spare = c.releaseSessionKey(target)
		c.Log("crawl failed %s: %v", target, err)
		return nil, spare
	}
	if resp.Blocked || resp.Status >= 400 {
		spare = c.releaseSessionKey(target)
	} else {
		c.settleSessionKey(target)
	}

	if resp.Blocked {
		// There is no real content on a block page, and parsing on would only yield a pile of noise
		if resp.RateLimited {
			// A 429 that is both short and title-less was also judged "blocked": the behaviour is unchanged (the give-up counters and the rest all stay the same), and the progress line honestly says rate limiting.
			c.report(target, fmt.Sprintf("the target is rate limiting (HTTP %d), refused", resp.Status))
		} else {
			c.report(target, "blocked by the WAF")
		}
		return nil, spare
	}

	// The hostname of a redirect landing may carry uppercase (common in IIS / NetBIOS enterprise environments: a 302 to http://INTRANET01/...).
	// All the links parsed out of the page have been through normalizeURL and their hostnames are lowercase; the landing is folded to lowercase only here, and from then on landing is used everywhere:
	// base (the same-origin check: mineScripts compares u.Host != base.Host, and without folding it would think its own scripts were off-site and not fetch the whole batch),
	// the page list c.pages, and the keys of the script clues (jsParams / jsMessages / jsGadgets) all use the same form.
	// If the keys were not uniform, a link on the page pointing back at itself (lowercase) and the landing (uppercase) would make BuildDOMTargets split the same page into two targets,
	// and the DOM stage would pay for one extra browser visit for nothing. A hostname that is lowercase already (the vast majority) is left as it is, not a byte changes.
	landing := resp.URL
	var base *url.URL
	if u, perr := url.Parse(landing); perr == nil {
		if lower := strings.ToLower(u.Host); lower != u.Host {
			u.Host = lower
			landing = u.String()
		}
		base = u
	}

	c.mu.Lock()
	c.pages = append(c.pages, landing)
	c.mu.Unlock()

	// The query parameters on the current page URL are themselves injection points
	c.pointsFromURL(target)

	if base == nil {
		return nil, spare
	}

	// The URL after a redirect has to be registered as well.
	//
	// The server throwing /dashboard at /login?returnUrl=%2Fdashboard&sso=1 is the most common
	// kind of redirect, and parameters like returnUrl are exactly the ones that matter. Looking only at the URL that was sent out,
	// not a single one of the parameters that grew during the redirect can be seen -- and they were added by the server itself,
	// which makes them more real than any parameter that was guessed.
	if resp.URL != target {
		c.pointsFromURL(normalizeURL(resp.URL))
	}

	// Technology identification comes before the content parsing.
	// A response with no content to crawl is exactly the most valuable one: a root path page that returns nothing but a JSON error has nothing on it,
	// but that error structure spells out which product the backend is, and that is often the only source of entries for such a host.
	techPaths := c.noteTech(base, resp)

	// The response headers are a piece of intelligence that costs nothing. The most valuable one is the CSP: to let its own front end run,
	// the site has to write every host it calls into it -- that is the authoritative host list the application wrote itself.
	// Those bytes come with every response, and not one of them used to be read.
	techPaths = append(techPaths, MineHeaders(base, resp.Header)...)

	if !resp.IsHTML() {
		// Non-HTML does not mean no intelligence. The runtime requests the renderer catches are almost all JSON APIs,
		// and their responses spell out the next-page URL, the related-resource URLs, and a whole set of URLs only the backend knows.
		// The request has already been sent, all that is left is to read it.
		fromBody := c.mineNonHTML(base, resp)
		c.report(target, fmt.Sprintf("status %d, non-HTML, read %d URLs", resp.Status, len(fromBody))+rateLimitedNote(resp))
		return append(techPaths, fromBody...), spare
	}

	// Error pages are parsed all the same.
	//
	// Throwing the whole page away as soon as the status code went past 400 used to mean throwing away two kinds of thing at once:
	// single-page applications generally return 404 for a deep route yet still serve the whole application shell, which contains the complete
	// navigation and bundles; and the 404 page of a traditional site often has the site search form hanging on it --
	// and a search box is exactly where reflected XSS comes up most easily.
	//
	// It is only the browser that is not spent on error pages: rendering once costs an order of magnitude more than parsing,
	// and running an error page usually does not grow anything new either.
	errorPage := resp.Status >= 400

	info := Extract(base, resp.Body)
	// The downgrades and discards of the extraction stage are recorded in the ledger: how many forms were treated as dangerous and not registered, and how many times an over-deeply nested page was read with the fallback tree instead.
	// It only counts and does not affect the crawl; it answers "why are there fewer forms/links on this page than expected".
	c.ledger.NoteExtract(info.DroppedForms, info.ParsedFallback, info.FallbackTruncated)
	// The content type says HTML but the content is JSON: common with old backends. HTML parsing reads nothing out of it,
	// so it is mined once more as a non-HTML response and the results of both sides are merged. Zero extra requests, and new URLs still go through all of collect's gates.
	if looksLikeJSONBody(resp.Body) {
		info.Links = append(info.Links, c.mineBodyText(base, resp)...)
	}
	mined := c.mineScripts(ctx, base, info.Scripts)
	var domSeq uint64 // the write sequence number used by parallel DOM mode, always 0 when it is not enabled
	if len(mined.Params) > 0 {
		c.mu.Lock()
		c.jsParams[stripFragmentURL(landing)] = mined.Params
		domSeq = c.nextDOMSeqLocked()
		c.mu.Unlock()
	}
	if len(mined.Messages) > 0 {
		c.mu.Lock()
		c.jsMessages[stripFragmentURL(landing)] = mined.Messages
		domSeq = c.nextDOMSeqLocked()
		c.mu.Unlock()
	}
	if len(mined.Gadgets) > 0 {
		c.mu.Lock()
		c.jsGadgets[stripFragmentURL(landing)] = mined.Gadgets
		c.mu.Unlock()
	}
	// The "endpoint + parameters" read out of the scripts are registered as injection points directly.
	// These parameters are spelled out in the application code and not guessed, so they deserve to be treated as first-class entries.
	for _, e := range mined.Endpoints {
		c.pointsFromMinedEndpoint(base, e)
	}
	links := append(info.Links, mined.Paths...)
	links = append(links, techPaths...)
	c.report(target, fmt.Sprintf("status %d, %d links, %d params", resp.Status, len(links), len(mined.Params))+rateLimitedNote(resp))

	// Really run the page once.
	//
	// Parsing only the HTML the server returned is not enough: the navigation, the lists and the API calls of a front-end application
	// are all produced only after the JS has run. More importantly, when the page runs it sends the real APIs
	// out with the real parameters, exactly as they are -- recording them is all it takes, with no need to pick them
	// out of minified bundles with regexes, let alone to guess.
	skipStub := offsite != "" && c.SkipOffsiteStubRender
	if skipStub && c.Renderer != nil && ctx.Err() == nil && !errorPage {
		c.ledger.NoteRenderSkipped() // an off-site redirect stub: by the setting it is not handed to the browser (which would follow it all the way off-site)
	}
	if c.Renderer != nil && ctx.Err() == nil && !errorPage && !skipStub {
		rr, rerr := c.Renderer.Render(ctx, resp.URL)
		c.ledger.NoteRender(RenderStat{
			Failed:          rerr != nil && ctx.Err() == nil,
			Timeout:         rerr != nil && ctx.Err() == nil && errors.Is(rerr, context.DeadlineExceeded),
			OffsiteStub:     offsite != "",
			BrowserRequests: len(rr.Requests),
		})
		if rerr == nil {
			before := len(links)
			links = append(links, rr.Links...)
			xhr := c.absorbRequests(rr.Requests)
			links = append(links, xhr...)
			if len(rr.Links) > before || len(xhr) > 0 {
				c.Log("rendered %s: HTML %d links, %d after rendering, %d runtime requests",
					shortenURL(target), before, len(rr.Links), len(rr.Requests))
			}
		}
	}
	for _, f := range info.Forms {
		c.pointsFromForm(f)
		// The submission URL of a GET form is itself a reachable page, but usually no <a> tag links to it.
		// Without adding it to the crawl queue, entries like a search results page would be missed entirely.
		if f.Method == http.MethodGet && f.Action != "" {
			links = append(links, f.Action)
		}
	}
	// Only at this point is the page considered done (links, forms, injection points and script names have all been registered): register it for parallel DOM mode.
	//
	// The key must be the same form as the one used by jsParams / jsMessages / c.pages (landing, the landing folded to lowercase),
	// not resp.URL: the consumer has to use this key to get the same set of script names as BuildDOMTargets does after the crawl ends,
	// and a non-uniform key would split the same page into two targets and make the mined parameter names unfindable -- silently less testing, with nothing to show it.
	c.noteDonePage(stripFragmentURL(landing), mined.Params, mined.Messages, domSeq)
	return links, spare
}

// collect filters and dedups the links produced by one level of the crawl, and returns the URLs for the next level.
func (c *Crawler) collect(found []string) []string {
	var next, register []string
	skipped := 0

	c.mu.Lock()
	for _, l := range found {
		// An ordinary anchor (#content) is not a new page: drop it first, which also unifies the links the renderer returns.
		l = dropPlainFragment(l)
		if !c.cfg.InScope(l) {
			c.ledger.noteRejected(c.cfg, l) // only charged to the ledger: an off-site host / blocked by an exclude rule
			continue
		}
		if c.cfg.IsDangerous(l) {
			// Links like logout and delete are never visited on our own initiative, otherwise the scanner would kick itself offline,
			// or destroy business data outright.
			skipped++
			c.ledger.noteDangerous(l, c.cfg.DangerousKeyword(l))
			continue
		}
		// The dedup is by sessionKey, while what is crawled and registered is still l as it was: when the same page comes back with a different token (on a site where the token
		// changes on every link, which would multiply the link count), only the first one is let through, and on a site with a stable token the first one is the session itself.
		// If the first one fails to be crawled, the variant that arrived later in the same batch (at most one, see variantSlot) steps in.
		key := sessionKey(l)
		if c.deadVariant[l] {
			continue
		}
		if c.seenURL[key] {
			// The slot is already taken by another token variant of the same page: keep one spare to step in when the claimant fails to be crawled (see variantSlot).
			c.parkSpare(key, l)
			continue
		}
		c.seenURL[key] = true
		register = append(register, l)

		// Only a limited few instances of the same endpoint are crawled.
		//
		// On a content site there may be tens of thousands of detail pages like /notice?id=xxx, but they go through
		// the same piece of template code, and scanning the first one and scanning the ten thousandth give exactly the same result. Without this limit,
		// the page budget would be entirely eaten by one kind of page and the rest of the endpoints on the site would never get their turn.
		sig := endpointSignature(http.MethodGet, l, queryNamesOf(l))
		// A URL with a query string goes through two more signature gates (see crawlgate.go for the details). One without a query string does not take the extra step.
		var qg *queryGate
		if strings.IndexByte(l, '?') >= 0 {
			qg = newQueryGate(l)
		}
		slots := 0 // the slots taken by route pages under this signature (only URLs with a verb-like value count, see routedUnder)
		if qg != nil {
			// Value routing: for parameters like ?page=X where the value decides the handler, the value counts into the signature too.
			qg.baseSig = sig
			sig += c.routeSuffix(qg)
			if qg.verbLike {
				slots = c.routedUnder[sig]
			}
		}
		if c.crawlSig[sig]+slots >= maxPagesPerEndpoint {
			if qg != nil && qg.overflow {
				c.routeCollapsed++
			} else {
				c.ledger.noteSigFold(sig, l) // the same template is already full: record the shape and one example, so the user can see what was folded
			}
			continue
		}
		// Facet navigation: yet another combination of known parameter names may only use the shared extra slots.
		// Injection points are unaffected -- the URLs in register are all still registered, all that is lost is crawling the same template again.
		if qg != nil && !c.facetAdmit(qg) {
			// The slot is charged all the same: the URLs that follow under the same signature have the same parameter names and the same facet verdict, and would be blocked the same way --
			// let "at most three per signature" drop them as before, rather than counting every one of them as blocked by the facet gate.
			// The count only counts URLs that were "fetched before, not fetched now".
			c.crawlSig[sig]++
			c.facetSkipped++
			continue
		}

		// The page cap for a single host. Under a wildcard scan dozens of hosts share the global budget,
		// and without this gate one content site among them could eat the whole budget.
		if c.MaxPagesPerHost > 0 {
			h := hostOfURL(l)
			if c.hostPages[h] >= c.MaxPagesPerHost {
				c.cappedByHost[h]++
				continue
			}
			c.hostPages[h]++
		}
		c.crawlSig[sig]++
		if qg != nil {
			c.routeCommit(qg)
		}

		if len(c.pages) < c.cfg.MaxPages {
			next = append(next, l)
			c.trackVariant(key, l)
		} else {
			// Record how many URLs were not crawled because of the page cap.
			// Without saying so, a user seeing "no vulnerabilities found" would think the site had been scanned in full,
			// while in fact only a part of it was looked at -- this is the same class of problem as being blocked by the WAF and saying nothing about it.
			c.cappedPages++
		}
	}
	c.mu.Unlock()

	// pointsFromURL takes the same lock internally, so it must be called outside the lock.
	// Even when some links are no longer crawled because of the depth or page cap, the parameters on their URLs are still registered as injection points,
	// so that the detection coverage is not held back by the crawl budget.
	for _, l := range register {
		c.pointsFromURL(l)
	}
	if skipped > 0 {
		c.Log("skipped %d destructive links", skipped)
	}
	return next
}

// crawlLevel crawls one level concurrently.
func (c *Crawler) crawlLevel(ctx context.Context, urls []string) []string {
	return c.collect(c.fetchLevel(ctx, urls))
}

// fetchLevel crawls all the URLs in one level concurrently, and returns the links found in them (not yet filtered or dedupped).
// [hook wellknown.go] split out of crawlLevel only so that level 0 can be crawled in two batches and then filtered together, see crawlFirstLevel.
func (c *Crawler) fetchLevel(ctx context.Context, urls []string) []string {
	sem := make(chan struct{}, c.cfg.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var found []string

	for i, u := range urls {
		if ctx.Err() != nil {
			c.ledger.addLeftover(len(urls) - i) // interrupted: the URLs in this level that have not had their turn yet (queued, not crawled)
			break
		}
		c.mu.Lock()
		over := len(c.pages) >= c.cfg.MaxPages
		if over {
			// The URLs in this level that have not had their turn were dropped by the page cap, so they are charged to the ledger.
			//
			// When they were queued the pages were not full yet, so the count in collect never counted them;
			// without making it up here, the summary at the end would under-report, or not report at all, when the pages hit the cap half way through this level.
			c.cappedPages += len(urls) - i
		}
		c.mu.Unlock()
		if over {
			break
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(target string) {
			defer wg.Done()
			defer func() { <-sem }()
			links := c.fetchOne(ctx, target)
			if len(links) == 0 {
				return
			}
			mu.Lock()
			found = append(found, links...)
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	return found
}

// Run crawls the site breadth-first, until the depth, the pages or the request budget is exhausted.
func (c *Crawler) Run(ctx context.Context) error {
	// When it is interrupted, the late seeds that had not made it through the gates yet are also "found but not crawled", so they are charged to the ledger (only a length is read).
	defer func() {
		if ctx.Err() != nil {
			c.mu.Lock()
			n := len(c.pendingSeeds)
			c.mu.Unlock()
			c.ledger.setLeftoverSeeds(n)
		}
	}()
	// First fish the entries out of robots.txt and the sitemap, and take them as the first level together with the starting target.
	// A few requests buy a batch of paths that would normally never be crawled, which is the best value for money there is.
	// [hook wellknown.go] the robots.txt and sitemap of the discovered hosts (the hosts in cfg.SeedURLs) are not read here: that waits until their
	// own crawl results from level 0 are in (a dead host is not read, and the first target request does not wait for them), see crawlFirstLevel.
	wellKnown := c.seedTargetWellKnown(ctx)
	if len(wellKnown) > 0 {
		c.Log("robots and sitemap together provided %d entries", len(wellKnown))
	}
	c.trackDiscoveredOrigins()

	var frontier []string
	skipped := 0
	c.mu.Lock()
	// The starting target and the externally fed URLs are taken as the first level together.
	// The fed URLs have to go through the scope gate too, otherwise one URL list could take the scan outside the authorised range.
	seeds := append([]string{}, c.cfg.Targets...)
	seeds = append(seeds, c.cfg.SeedURLs...)
	seeds = append(seeds, wellKnown...)
	nEntries := len(c.cfg.Targets) + len(c.cfg.SeedURLs) // the ones before this point are entries, the rest were brought in by robots / sitemap
	for si, t := range seeds {
		n := normalizeURL(t)
		if !c.cfg.InScope(n) {
			skipped++
			c.ledger.noteRejected(c.cfg, n)
			if si < nEntries {
				c.ledger.noteEntrySkipped(n, report.ErrClassSkippedScope)
			}
			continue
		}
		if c.cfg.IsDangerous(n) {
			skipped++
			c.ledger.noteDangerous(n, c.cfg.DangerousKeyword(n))
			if si < nEntries {
				c.ledger.noteEntrySkipped(n, report.ErrClassSkippedDangerous)
			}
			continue
		}
		// A starting URL the user pasted in may carry a session token: it is crawled as it is, and the token only takes part in the dedup (see sessionKey).
		key := sessionKey(n)
		if c.seenURL[key] {
			c.parkSpare(key, n) // same as collect: when the slot is taken, keep one spare
			continue
		}
		c.seenURL[key] = true
		c.trackVariant(key, n)
		frontier = append(frontier, n)
		if si < nEntries {
			c.ledger.markEntry(n) // record the result of crawling it, see EntryOutcome
		}
	}
	c.mu.Unlock()
	if skipped > 0 {
		c.Log("%d fed URLs were skipped for being out of scope or pointing at a destructive action", skipped)
	}

	depth := 0
	for depth <= c.cfg.MaxDepth {
		if err := ctx.Err(); err != nil {
			c.ledger.addLeftover(len(frontier)) // interrupted: the URLs already lined up for the next level and not crawled
			return err
		}
		if depth == 0 && c.wkLive.p.Load() != nil { // [hook wellknown.go] there are discovered hosts: level 0 is crawled in two batches, see crawlFirstLevel
			var ran bool
			if frontier, ran = c.crawlFirstLevel(ctx, frontier, wellKnown); !ran {
				break
			}
			depth++
			continue
		}
		// The seeds that arrived during the crawl (the archive queries run in parallel) are merged into this level.
		frontier = append(frontier, c.admitSeeds(c.takePendingSeeds())...)
		if len(frontier) == 0 {
			// The queue is empty and the archives may not be back yet: leave it to crawlLateSeeds below to wait.
			break
		}
		c.Log("crawling level %d, %d URLs at this level", depth, len(frontier))
		frontier = c.crawlLevel(ctx, frontier)
		depth++
	}
	// Something still left in the queue when the levels are used up means it was the depth cap that truncated the crawl.
	if len(frontier) > 0 {
		c.mu.Lock()
		c.cappedDepth = len(frontier)
		c.mu.Unlock()
		if ctx.Err() != nil {
			// Interrupted exactly in the last level: these URLs are both the ones the depth did not expand and the ones still queued when interrupted.
			// Each ledger records them once (they overlap only on this one boundary, and the "queued when interrupted" in the ledger is a lower bound).
			c.ledger.addLeftover(len(frontier))
		}
	}
	// The seeds that arrive only after the main loop ends (the queue is empty or the levels are used up) are picked up here.
	c.crawlLateSeeds(ctx, depth)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.Log("crawl complete: %d pages, %d endpoints, %d injection points",
		len(c.pages), len(c.seenSig), len(c.points))
	return nil
}

// lateSeedBudgetDiv decides what fraction of the page cap the extra part of the late seed crawl may take at most: a quarter.
//
// The late seed crawl is one extra round outside the main loop, and it must not eat the page budget without a cap --
// one archive query can bring back a few thousand URLs, and each of them still has to be expanded a few levels further. A quarter is enough to walk through that batch of URLs
// themselves and their first few levels, while leaving three quarters of the page cap in reserve.
// No slots are reserved for it: the main crawl runs first, and the late seeds only eat what the main crawl leaves.
const lateSeedBudgetDiv = 4

// admitLateSeeds puts seeds through the scope and the dedup just like admitSeeds; when chargeHost is true it also charges the seeds to the per-host page cap.
//
// Only the part the old logic would not have crawled anyway (the shadow depth has already gone past MaxDepth) is charged: that is the one extra round
// outside the main loop, and in a wildcard scan where dozens of hosts share a budget, a batch of archive URLs on one large host
// can squeeze out the slots of every host after it -- which is exactly what the per-host cap is there to block.
// The part the old logic would have crawled anyway (seeds that arrived while the depth loop was still alive, which the old logic did not put under a per-host cap) is not charged:
// a review proved that charging all of them would make the "the host is already at its cap and seeds are sent in later" scenario crawl less than before the change.
func (c *Crawler) admitLateSeeds(urls []string, chargeHost bool) []string {
	admitted := c.admitSeeds(urls)
	if !chargeHost || c.MaxPagesPerHost <= 0 || len(admitted) == 0 {
		return admitted
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := admitted[:0]
	for _, u := range admitted {
		h := hostOfURL(u)
		if c.hostPages[h] >= c.MaxPagesPerHost {
			c.lateCapped++
			continue
		}
		c.hostPages[h]++
		out = append(out, u)
	}
	return out
}

// crawlLateSeeds catches the seeds that arrive only after the main loop ends, treats every batch as an entry on the same footing as the starting target,
// and counts the depth again from level 0.
//
// There used to be two gaps. First, the main loop only waited for seeds when the queue was empty: on a site where the levels ran out first,
// there was nobody to fetch the URLs the archives delivered late (the engine merely waited for the archives to finish, and AddSeeds had nobody to feed).
// Second, the seeds that did arrive after the queue emptied were crawled on from the depth already used, while the comment said
// "on the same footing as the starting target, taking up no depth", so on a site with only two levels the seeds that followed could only be crawled two levels.
//
// The caps (all of them are needed):
//   - they are only taken after the main loop ends, so they do not take the main crawl's slots;
//   - for the few levels the old logic would have crawled anyway (depth <= MaxDepth) the depth has no extra limit, exactly as before;
//     the levels the old logic could not reach (the extra part) take at most a quarter of MaxPages in all;
//   - only the part the old logic could not reach (after the depth is already used up) is charged to the per-host page cap (admitLateSeeds);
//   - the page cap itself is still policed by crawlLevel as before.
//
// There is more than one batch of late seeds (the engine sends the subdomain seeds first and the archive URLs a few minutes later), and the second batch often arrives while
// the waves of the first batch are still being crawled. The old logic merged the seeds that arrived along the way into the queue at the start of every level, and set no extra budget for them;
// here they are merged in at the start of every wave in the same way -- but only while the shadow depth has not gone past MaxDepth yet (the old logic's depth loop is still alive and
// it would merge them too), otherwise the second batch would wait for the waves of the first to finish and fall into the quarter budget above, and pages the old logic could crawl would not be crawled.
// A batch that arrives once the shadow depth has gone past MaxDepth is not merged in: the old logic would not have crawled it at all, so it is left to the outer loop as a new batch on the same footing,
// counting the depth in full from level 0.
//
// The seeds (and their descendants) blocked by these two caps are recorded in lateCapped, see LateSeedsCapped.
func (c *Crawler) crawlLateSeeds(ctx context.Context, depth int) {
	budget := c.cfg.MaxPages / lateSeedBudgetDiv
	for ctx.Err() == nil && (c.hasPendingSeeds() || c.awaitSeeds(ctx)) {
		frontier := c.admitLateSeeds(c.takePendingSeeds(), depth > c.cfg.MaxDepth)
		wave := 0
		for ; wave <= c.cfg.MaxDepth && ctx.Err() == nil; wave++ {
			if wave > 0 && depth <= c.cfg.MaxDepth {
				// The seeds that arrived along the way are merged into this wave (just as the old logic merged them into the queue at the start of a level, with no extra budget).
				//
				// The seeds merged in count from level 0 and get the full depth: in the old logic they were "on the same footing as the starting target",
				// and their descendants could go all the way to MaxDepth levels. Carrying on with the levels left over from the previous batch would lose the deepest few levels of the second batch
				// (and the engine sends exactly two batches: the subdomain seeds and the archive seeds a few minutes later).
				if late := c.admitLateSeeds(c.takePendingSeeds(), false); len(late) > 0 {
					frontier = append(frontier, late...)
					wave = 0
				}
			}
			if len(frontier) == 0 {
				break // only finish when it is still empty after the merge
			}
			if depth > c.cfg.MaxDepth {
				// A level the old logic could not reach: it takes the extra budget.
				frontier = c.trimToLateBudget(frontier, &budget)
				if len(frontier) == 0 {
					break
				}
			}
			c.Log("crawling late seed level %d, %d URLs at this level", wave, len(frontier))
			frontier = c.crawlLevel(ctx, frontier)
			depth++
			if ctx.Err() != nil {
				c.ledger.addLeftover(len(frontier)) // interrupted: the next level of this batch, just lined up
			}
		}
		// Something still left in the queue when the levels of this batch are used up: that is truncation by the depth cap all the same.
		if wave > c.cfg.MaxDepth && len(frontier) > 0 {
			c.mu.Lock()
			c.cappedDepth += len(frontier)
			c.mu.Unlock()
		}
	}
}

// trimToLateBudget trims a level the old logic could not reach down to within the budget, and deducts the part this level used from the budget.
//
// Which ledger the blocked URLs go to depends on which is tighter: when the late seed budget is tighter they go to lateCapped;
// when the global page cap has fewer slots left, they go to cappedPages (which is also how crawlLevel records it when the pages hit the cap) --
// the two ledgers do not overlap, and URLs that should be charged to the page cap are not counted against the seeds.
func (c *Crawler) trimToLateBudget(frontier []string, budget *int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit := *budget
	byPages := false
	if room := max(c.cfg.MaxPages-len(c.pages), 0); room < limit {
		limit, byPages = room, true
	}
	if len(frontier) > limit {
		if byPages {
			c.cappedPages += len(frontier) - limit
		} else {
			c.lateCapped += len(frontier) - limit
		}
		frontier = frontier[:limit]
	}
	*budget -= len(frontier)
	return frontier
}

// LateSeedsCapped returns how many late seeds (and their descendants) were not crawled because of two caps: the page budget of
// the extra part of the late seed crawl (a quarter of MaxPages), and the per-host page cap.
//
// It does not overlap with Capped or HostCapped: those do not contain these URLs, so they can simply be added up in a summary.
// The parameters on the blocked URLs have still been registered as injection points (archive URLs are registered before they enter the queue), all that is lost is crawling the pages themselves.
func (c *Crawler) LateSeedsCapped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lateCapped
}

// FacetSkipped returns the number of URLs the facet-navigation gate blocked and did not queue for crawling.
//
// The parameters on those URLs are still registered as injection points, all that is lost is crawling the same template over again.
func (c *Crawler) FacetSkipped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.facetSkipped
}

// RouteCollapsed returns the number of URLs in value-routed URLs that were still folded and not crawled: once the distinct values of the same
// route parameter on one path go past routeValueCap, the extra values fall back to the original signature, and the ones with no slot left are dropped.
//
// The parameters on the URLs are still registered as injection points, all that is lost is that the pages for those few values were not crawled.
func (c *Crawler) RouteCollapsed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.routeCollapsed
}

// pointsFromMinedEndpoint turns an endpoint read out of the scripts into injection points.
func (c *Crawler) pointsFromMinedEndpoint(base *url.URL, e MinedEndpoint) {
	ref, err := url.Parse(e.Path)
	if err != nil {
		return
	}
	abs := normalizeURL(base.ResolveReference(ref).String())
	if !c.cfg.InScope(abs) || c.cfg.IsDangerous(abs) {
		return
	}

	r := newRequest(http.MethodGet, abs)
	for _, name := range e.Params {
		if c.cfg.SkipParam(name) {
			continue
		}
		// The value is left empty. The real value is unknown, but what an injection test cares about is whether the parameter name is reflected,
		// and an empty value avoids carrying business data along.
		r.Params[name] = []string{""}
	}
	if len(r.Params) == 0 {
		return
	}
	c.addPointsForRequest(r, model.LocQuery)
}

// report reports one step of crawl progress.
func (c *Crawler) report(target, note string) {
	if c.Progress == nil {
		return
	}
	c.mu.Lock()
	done := len(c.pages)
	queued := len(c.seenURL)
	c.mu.Unlock()
	c.Progress(done, queued, shortenURL(target), note)
}

// Capped returns the number of URLs that were not crawled because of the various caps.
//
// Reporting it is necessary: after a cap truncates the crawl, the sentence "no vulnerabilities found" only applies to the part that was crawled,
// and the user has to know whether to raise the cap and run again. This is the same class of problem as being blocked by the WAF and saying nothing about it.
func (c *Crawler) Capped() (byPages, byDepth int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cappedPages, c.cappedDepth
}

// HostCap is the number of URLs a given host crawled less because of the per-host page cap.
type HostCap struct {
	Host    string
	Dropped int
}

// HostCapped returns the total number of URLs that were not crawled because of the per-host page cap (wildcard mode),
// plus the breakdown per host, with the ones that crawled the least first.
//
// It is a method of its own rather than being merged into Capped: this cap only exists in a wildcard scan, and
// raising the global "Max pages" has no effect on it whatsoever -- the user has to be able to see clearly which one to adjust.
func (c *Crawler) HostCapped() (dropped int, hosts []HostCap) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for h, n := range c.cappedByHost {
		dropped += n
		hosts = append(hosts, HostCap{Host: h, Dropped: n})
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Dropped != hosts[j].Dropped {
			return hosts[i].Dropped > hosts[j].Dropped
		}
		return hosts[i].Host < hosts[j].Host
	})
	return dropped, hosts
}
