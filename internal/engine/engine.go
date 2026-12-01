// Package engine orchestrates the flow of one complete scan in a single place.
//
// It was pulled out so that the command line and the web UI run the same piece of code. If
// each side implemented it separately they would certainly drift -- a false positive fixed on
// the command line would still be there in the UI. So this package is responsible only for
// "which things to do in what order"; how the results are presented and where they are
// written to disk is left entirely to the caller through Sink.
package engine

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// Options are the flow switches that sit outside config.Config.
//
// They live here rather than being stuffed into config.Config because what they decide is
// "how this run goes", not "the scope and the limits of the scan". The latter has to be kept
// on record together with the report, the former does not.
type Options struct {
	// Confirm, when true, sends real attack payloads to verify execution; otherwise only harmless probes are sent.
	Confirm bool
	// Sequential, when true, starts detection only after the whole crawl has finished, not in parallel.
	Sequential bool
	// ParamFuzz, when true, takes the parameter names mined from the scripts and tries them on the known endpoints.
	ParamFuzz bool
	// BlindURL, when non-empty, plants blind payloads and uses it as the callback URL.
	BlindURL string
	// NoRender, when true, does not render pages with the browser (this affects only the crawl, not DOM detection).
	NoRender bool
	// NoFingerprint, when true, skips technology identification and known-entry probing.
	NoFingerprint bool
	// NoPassive, when true, does not query the web archives or other passive intelligence sources.
	NoPassive bool
	// PassiveSubs, when true, additionally queries subdomains.
	PassiveSubs bool
	// PassiveMax limits how many endpoints are adopted from the passive intelligence sources.
	PassiveMax int
	// Wildcards is the list of apex domains of the wildcard targets; when non-empty, host discovery runs first.
	Wildcards []string
	// PagesPerHost limits how many pages one host is fetched at most; it only means something in wildcard mode.
	PagesPerHost int
	// MaxHosts limits how many hosts are scanned at most in wildcard mode.
	MaxHosts int
	// AllowPrivate, when true, does not filter out hosts that resolve to an internal address.
	AllowPrivate bool
	// ParallelDOM, when true, runs DOM detection early on the pages already crawled while the crawl is still going (by default it starts only once the crawl is done).
	// It is ignored when used together with Sequential / Confirm / no browser; the engine states the reason and runs the default flow.
	ParallelDOM bool
	// DOMPageCap limits how many pages this DOM detection round tests at most; 0 means unlimited (the same as before).
	//
	// The size of this round is counted as "pages + endpoints with parameters", which on a
	// large site can reach thousands of targets, and every one of them has to be opened in the
	// browser and taken through the full taint trace, making it the most time-consuming step
	// of the whole scan. When a quick verdict is wanted (especially in the graphical
	// interface) it should be pressed down to an acceptable range instead of leaving nothing
	// to do but wait.
	DOMPageCap int
	// VerboseJSON, when true, always carries Diagnostics in the report (Summary); otherwise they are carried only in a degenerate scan,
	// see diagnosticsWanted. The web version does not use it: the history always takes them from Result.Diagnostics.
	VerboseJSON bool
	// Caps are the five adjustable fixed caps (deep-mining quota, robots/sitemap entry counts); all 0 = all defaults,
	// word for word the same as before this group of options was added. The value ranges are validated by the caller first with Caps.Validate, see crawler/capopts.go.
	Caps crawler.CapOptions

	// passiveRL counts the rate-limited responses to the web archive / passive intelligence source queries (counting only, behaviour unchanged); it is set at the start of Run, callers need not care.
	passiveRL *passive.RateTally
}

// Sink receives everything the engine produces.
//
// The command line prints it to the terminal, the web UI pushes it to the browser, and a test
// can collect it in memory. The engine itself touches no output device and writes no file.
type Sink interface {
	// Log is progress information aimed at the user.
	Log(format string, args ...any)
	// Verbose is the detail that is only needed when troubleshooting.
	Verbose(format string, args ...any)
	// CrawlProgress is called back once for every page that finishes being fetched.
	CrawlProgress(done, queued int, url, note string)
	// ScanProgress is called back once for every injection point that finishes being tested.
	ScanProgress(ev scanner.Event)
	// Finding is called back the moment a problem is found; seq is a unified number starting at 1.
	//
	// It calls back immediately rather than handing everything over once the scan is done
	// because one scan easily runs for tens of minutes: if it is interrupted, banned or loses
	// power half way, what has already been found must not disappear with it.
	Finding(f *model.Finding, seq int)
}

// Result is the output of one scan.
type Result struct {
	Report *report.Report
	// Pages are the URLs of the pages that were fetched.
	Pages []string
	// Points are all the injection points that were registered.
	Points []*model.InjectionPoint
	// BlindTable is the reference table of the blind plantings; it is empty when nothing was planted.
	BlindTable string
	// Interrupted being true means the scan was interrupted and the result covers only the part that completed.
	Interrupted bool
	// Diagnostics is the crawl ledger (entry landing, crawl health, why discovered URLs were not fetched, render ledger); every scan has one.
	//
	// It is not inside the command line JSON's coverage: coverage means "a truncation
	// happened", while the counts for folds and off-site links are non-zero on almost every
	// scan. In the report (Report.Summary.Diagnostics) it is carried only in a degenerate scan
	// or with VerboseJSON; the web version's history always uses the full version here.
	Diagnostics *report.Diagnostics
	// PartialPoints is the number of injection points that reflected but whose probe did not reflect in full, so the verdict is not certain.
	PartialPoints int64
	// GadgetReads are the positions mined from the scripts where "a property that was never assigned is read, and it flows into a dangerous sink".
	//
	// They are only given when this host really can be prototype-chain polluted -- if it
	// cannot be polluted, these positions are just ordinary default-value handling and
	// reporting them is noise.
	// When it is tainted they are the link in the chain from a primitive to arbitrary code execution.
	GadgetReads map[string][]crawler.GadgetRead
	// BlockedHosts are the hosts that were given up on because of continuous blocking.
	BlockedHosts []string
	// Outliers are the reflections whose encoding is unusual and worth a human glance.
	Outliers []scanner.EscapeOutlier
	// Session is the actual state of the login credentials.
	//
	// When the credentials are broken, "no vulnerabilities found" means nothing -- what was
	// scanned is not the area that was meant to be scanned at all.
	Session scanner.SessionState
	// Gadgets are the known exploitable constructs matched in the front-end libraries the pages use.
	//
	// It answers the question a character probe cannot: does this version of this library have
	// a publicly known way in. The most valuable ones are those that still hold after the site
	// has sanitised -- that is where the routine checks stop.
	Gadgets []scanner.MatchedGadget
	// MessageLeads are the message handlers that do not check the origin and can still reach a dangerous sink.
	//
	// They are not findings, they are leads: the entry point really is open, but making it go
	// through usually means building the message structure the handler recognises, and a
	// generic probe sending a plain string never gets into that branch. Listing the entry
	// points is what gives a human something to work with.
	MessageLeads map[string][]crawler.MessageHandler
}

// Run performs one complete scan.
//
// When ctx is cancelled it stops as soon as it can, but still returns the results already
// produced rather than throwing them away -- half an hour of scanning should not all be lost
// because Ctrl+C was pressed once.
func Run(ctx context.Context, cfg *config.Config, opts Options, sink Sink) (*Result, error) {
	started := time.Now()
	cli := httpx.New(cfg)
	opts.passiveRL = &passive.RateTally{}

	// ---- verify the login credentials once first ----
	//
	// It goes first because broken credentials cost too much: the user thinks they are
	// scanning the area behind the login, while what is actually being scanned is still the
	// public pages, and the public pages were scanned by thousands of people long ago.
	// Finding out after tens of minutes of scanning that the credentials had expired wastes
	// that whole round.
	sessionState := checkSession(ctx, cfg, cli, sink.Log)

	// ---- browser ----
	// It has to be ready before the crawl: a front-end rendered site can only be crawled with it.
	var ver scanner.Verifier
	var renderer crawler.Renderer
	var browser *verify.Browser
	if (cfg.VerifyExec || cfg.EnableDOM) && ctx.Err() == nil {
		sink.Log("starting the headless browser...")
		br, err := verify.NewBrowser(ctx, cfg)
		if err != nil {
			sink.Log("Warning: %v", err)
			sink.Log("      browser verification will be skipped, the result confidence tops out at probable, DOM detection is unavailable.")
			sink.Log("      front-end rendered sites will also be impossible to crawl. --browser-path can point at the browser.")
		} else {
			browser = br
			br.Log = sink.Verbose // progress information such as browser recycling
			defer br.Close()
			ver = br
			if !opts.NoRender {
				renderer = browserRenderer{br}
			}
		}
	}
	_ = browser

	// ---- crawler ----
	cw := crawler.New(cfg, cli)
	cw.Log = sink.Verbose
	cw.Progress = sink.CrawlProgress
	cw.Renderer = renderer
	cw.NoFingerprint = opts.NoFingerprint
	cw.MaxPassiveEndpoints = opts.PassiveMax
	// The adjustable caps must be set before Run. With everything at its default, SetCaps changes nothing and says nothing.
	if !opts.Caps.IsZero() {
		sink.Log("advanced cap: %s", describeCaps(opts.Caps.Normalized()))
		for _, n := range cw.SetCaps(opts.Caps) {
			sink.Log("      Caution: %s", n)
		}
	}

	hostsDropped := 0
	var droppedNames []string
	if len(opts.Wildcards) > 0 && ctx.Err() == nil {
		cw.MaxPagesPerHost = opts.PagesPerHost
		seedsBefore := len(cfg.SeedURLs)
		droppedNames = discoverHosts(ctx, cfg, opts, sink.Log)
		hostsDropped = len(droppedNames)
		protectDiscoveredHosts(cli, cfg, seedsBefore)
	}
	// Hint the moment each cap is first reached, instead of waiting for the closing summary hours later.
	//
	// The watcher goroutine really has to have exited before we return: if we only signal and
	// do not wait, it may say its last sentence after Run has returned and the scan has
	// already wrapped up, and that sentence would then land after "finished".
	watchDone := make(chan struct{})
	crawlDone := make(chan struct{})
	watchExited := make(chan struct{})
	go func() {
		defer close(watchExited)
		watchCaps(ctx, watchDone, crawlDone, cfg, cw, cli, sink)
	}()
	defer func() {
		close(watchDone)
		<-watchExited
	}()
	// ---- passive intelligence in parallel with the crawl ----
	//
	// Querying the web archives takes two or three minutes (on a large site Wayback alone
	// needs twenty-odd paged fetches). It used to block ahead of the crawl, so at the start
	// the user stared at a single line saying "querying the passive intelligence sources" and
	// waited, with not one piece of progress, unable to tell whether it was working or stuck.
	//
	// Now the two things run at the same time: the crawl starts from the entry target
	// immediately, and the URLs the archives come back with are inserted into the crawl queue
	// afterwards. When the crawl queue is empty but the archives have not come back yet, the
	// crawl waits for them a moment, otherwise those URLs were queried for nothing.
	var passiveDone chan struct{}
	if !opts.NoPassive && ctx.Err() == nil {
		passiveDone = make(chan struct{})
		cw.SetSeedGate(passiveDone)
		go func() {
			defer close(passiveDone)
			collectPassive(ctx, cfg, cw, opts, sink.Log)
		}()
	}

	sc := scanner.New(cfg, cli, ver)
	sc.Log = sink.Log
	sc.Verbose = sink.Verbose
	sc.Progress = sink.ScanProgress

	// The finding callbacks run serially and are numbered uniformly.
	//
	// Detection is concurrent, so the order in which results are registered is not fixed.
	// Without serialising, the numbers would jump around and the order in the live-write file
	// would not line up with the numbers either, which makes checking afterwards very hard.
	seq := newCounter()
	sc.OnFinding = func(fd *model.Finding, _ int) {
		sink.Finding(fd, seq.next())
	}

	// ---- crawl in parallel with reconnaissance ----
	//
	// Crawling a large site takes anywhere from a few minutes to tens of minutes. If testing
	// only starts once everything has been fetched, the user sees not one result during that
	// stretch, and stopping half way leaves nothing behind at all. So an injection point is
	// pushed to the reconnaissance goroutine the moment it is found, and the two things run at
	// the same time.
	//
	// This does not add to the target's load: the rate, the request budget and the in-flight
	// concurrency are all managed by the same HTTP client, so running in parallel only changes
	// how the quota is split between the two stages, it does not change the total.
	//
	// Confirm mode does not take this path. That mode really does send attack payloads, and
	// interleaving it with the crawl makes it very hard to judge which step caused a problem,
	// while the gain is not worth that uncertainty.
	streaming := !opts.Sequential && !opts.Confirm
	stream := startReconStream(ctx, cw, sc, streaming)
	if streaming {
		sink.Log("crawling the site while reconnoitring the injection points already found (harmless probes only)...")
	} else {
		sink.Log("crawling the site...")
	}

	// ---- parallel DOM ----
	//
	// Off by default. When it is on and the conditions are met, DOM detection runs on the
	// pages already crawled while the crawl is still going; pages not tested in time are
	// completed after the crawl (see scanner/domstream.go). The defer below guarantees that
	// whichever path we return by, the early-detection goroutines have already stopped before
	// the browser is closed / the report is produced.
	dom := startParallelDOM(ctx, opts, cfg, ver, browser, sc, cw, scanner.DOMStreamOptions{
		Pool:             cfg.BrowserPool,
		Concurrency:      cfg.Concurrency,
		CrawlUsesBrowser: renderer != nil,
		Feed:             cw.DOMFeedSince,
		Logf:             sink.Log,
		Verbosef:         sink.Verbose,
	}, sink)
	defer func() {
		if dom != nil {
			dom.Stop()
		}
	}()

	crawlErr := cw.Run(ctx)
	close(crawlDone)
	if dom != nil {
		dom.CrawlEnded() // do not wait for it: early detection carries on after the crawl ends, at the same time as the reflected reconnaissance wraps up
	}
	// The crawler itself waits on the archive gate (crawlLateSeeds) once its main loop ends,
	// and does the same when the levels run out; this is only a fallback: when Run returns
	// early because of a cancellation or the like, the archive goroutine may still be writing
	// statistics, so wait for it to wrap up, to keep the numbers used later from being only
	// half written.
	if passiveDone != nil {
		<-passiveDone
	}
	stream.wait()
	if crawlErr != nil && ctx.Err() == nil {
		return nil, crawlErr
	}

	points := cw.Points()
	pages := cw.Pages()
	if techs := cw.Techs(); len(techs) > 0 {
		names := make([]string, 0, len(techs))
		for t := range techs {
			names = append(names, t)
		}
		sort.Strings(names)
		sink.Log("identified technologies: %s", strings.Join(names, ", "))
	}
	sink.Log("found %d pages, %d endpoints, %d injection points", len(pages), cw.Endpoints(), len(points))
	reportCaps(cfg, cw, hostsDropped, sink)
	reportFolds(cw, sink)
	diag := collectDiagnostics(cfg, cw)
	reportLedger(diag, len(pages), sink)

	// ---- param discovery ----
	//
	// The crawler can only find the parameters that are written out on the page. Many
	// parameters are neither in a link nor in a form, and appear just once where a front-end
	// script assembles a URL. Those names are tried in bulk against the known endpoints, and
	// only the ones that reflect count, which fills in the coverage without conjuring up large
	// numbers of injection points that do not exist.
	var fuzzExtra []*model.InjectionPoint
	if opts.ParamFuzz && ctx.Err() == nil {
		pool := scanner.ParamPool(cw.ScriptParams(), points, 120)
		eps := scanner.EndpointsForFuzz(pages, points)
		if len(pool) > 0 && len(eps) > 0 {
			sink.Log("probing candidate parameters: %d names x %d endpoints...", len(pool), len(eps))
			if extra := sc.DiscoverParams(ctx, eps, pool); len(extra) > 0 {
				sink.Log("param discovery found %d new reflecting parameters", len(extra))
				fuzzExtra = extra
				points = append(points, extra...)
			}
		}
	}

	// ---- reflected ----
	if ctx.Err() == nil {
		switch {
		case opts.Confirm:
			sink.Log("")
			sink.Log("verifying reflected XSS (attack payloads will be sent)...")
			sc.Mode = scanner.ModeConfirm
			sc.ScanReflected(ctx, points)
		case streaming:
			// The injection points found during the crawl stage were already tested while
			// crawling, so here we only top up the ones param discovery newly created --
			// they only appeared after the crawl had ended.
			if len(fuzzExtra) > 0 {
				sink.Log("")
				sink.Log("reconnoitring the %d injection points newly found by param discovery...", len(fuzzExtra))
				sc.ScanRecon(ctx, fuzzExtra)
			}
		default:
			sink.Log("")
			sink.Log("reconnoitring the injection points, %d parameters in all (harmless probes only)...", len(points))
			sc.ScanRecon(ctx, points)
		}
	}

	// ---- blind planting ----
	//
	// Blind XSS targets the positions whose result cannot be seen on the spot: support
	// tickets, back-office logs, admin panels, email notifications. When the data is rendered
	// in those places it is somebody else's browser that fires, the scanner never sees the
	// response, and it can only be confirmed by an out-of-band callback. So this step produces
	// no verdict, it only records the planting positions properly.
	var blindTable string
	if opts.BlindURL != "" && ctx.Err() == nil {
		sink.Log("")
		sink.Log("planting blind payloads (callback %s)...", opts.BlindURL)
		if plants := sc.ScanBlind(ctx, points, opts.BlindURL); len(plants) > 0 {
			blindTable = scanner.BlindTable(plants, opts.BlindURL)
			sink.Log("planted %d, the reference table has been live-written. The callback may take anywhere from minutes to days to arrive.", len(plants))
		} else {
			sink.Log("no position to plant in")
		}
	}

	// ---- stored ----
	if cfg.EnableStored && ctx.Err() == nil {
		sink.Log("detecting stored XSS...")
		sc.ScanStored(ctx, points, pages)
	}

	// ---- multi-parameter combination ----
	//
	// It comes after the per-parameter reconnaissance: that round already judged whether each
	// parameter can be exploited on its own, so this round only reports the ones that "only
	// work in combination", which avoids repeating the earlier round.
	if cfg.TestCombo && ctx.Err() == nil {
		sc.ScanMultiParam(ctx, points)
	}

	// ---- DOM ----
	//
	// Parallel DOM is called off here (whether or not ctx has already been cancelled), but we
	// do not sit waiting on the goroutines that are still on the step in their hands; they are
	// all waited out before the report is produced (see dom.Stop below).
	dom.Quiesce()

	domRan := false // whether the DOM stage was really entered; the "the query string probe was switched off" in the coverage record is predicated on it
	if cfg.EnableDOM && ver != nil && ctx.Err() == nil {
		domRan = true
		targets := scanner.BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers())
		targets = capDOMTargets(targets, opts.DOMPageCap, sink)
		if dom == nil {
			sink.Log("detecting DOM XSS, %d pages in all...", len(targets))
			sc.ScanDOM(ctx, targets)
		} else {
			scanDOMFinal(ctx, sc, dom, targets, sink)
		}
	}

	// Before the report is produced, the early-detection goroutines must all have exited: they must not still be registering findings.
	dom.Stop()

	interrupted := ctx.Err() != nil
	if interrupted {
		sink.Log("")
		sink.Log("the scan was interrupted, below are the results for the part that completed.")
	}

	// ---- report ----
	// Whether the budget is exhausted can only be looked at once every stage has run, so the coverage is only summed up here.
	sum := report.Summary{
		Requests:        cli.Sent(),
		Pages:           len(pages),
		Endpoints:       cw.Endpoints(),
		InjectionPoints: len(points),
		ReflectedPoints: sc.Stats.PointsReflect.Load(),
		ProtectedPoints: sc.Stats.PointsProtect.Load(),
		PayloadsSent:    sc.Stats.PayloadsSent.Load(),
		BrowserChecks:   sc.Stats.BrowserChecks.Load(),
		Blocked:         cli.Blocked() + sc.Stats.Blocked.Load(),
		Coverage:        collectCoverage(cfg, cw, cli, hostsDropped, droppedNames),
	}
	if diagnosticsWanted(diag, len(pages), opts.VerboseJSON) {
		sum.Diagnostics = diag
	}
	// Merge into the coverage record the hosts where accumulated blocking switched the DOM
	// query string probe off and where the round really was skipped because of it this time
	// (per host, no longer one global rule for all; nothing is merged when the DOM stage did
	// not run, see queryProbeCoverage).
	sum.Coverage = queryProbeCoverage(sum.Coverage, domRan, sc)
	// Target rate limiting (HTTP 429, or a 503 with Retry-After) is merged in read-only: it changes no request, and a few occasional 429s are not written into the record.
	rlProbes, rlAux, rlScanHosts := sc.RateLimitStats()
	rlPages, rlPageHosts := cw.RateLimitedPages()
	rlIn := rateLimitInputs{
		HTTP: cli.RateStats(), Probes: rlProbes, Aux: rlAux, ScanHosts: rlScanHosts,
		PagesLimited: rlPages, PageHosts: rlPageHosts, PassiveLimited: opts.passiveRL.Count(), Pages: len(pages),
	}
	sum.Coverage = withRateLimit(sum.Coverage, rlIn)
	rep := report.Build(cfg.Targets, started, sc.Findings(), sum)
	rep.Techs = cw.Techs()

	// Account separately for the data-flow patterns that were folded away, so the user does not think something was missed.
	if folded := sc.DOMPatternSummary(); len(folded) > 0 {
		sink.Log("")
		sink.Log("the following data flows recur on several pages, only the first %d of each kind were kept:", 4)
		for _, k := range report.SortedKeys(folded) {
			sink.Log("  %-48s %d sites in all", k, folded[k])
		}
	}

	reportBudget(cfg, cli, sink)
	reportRateLimit(sum.Coverage, rlIn, sink)

	return &Result{
		Report:        rep,
		PartialPoints: sc.Stats.PointsPartial.Load(),
		Outliers:      sc.EscapeOutliers(),
		Gadgets:       sc.Gadgets(),
		Session:       sessionState,
		MessageLeads:  riskyMessageHandlers(cw),
		GadgetReads:   reachableGadgetReads(cw, sc),
		BlockedHosts:  sc.BlockedHosts(),
		Pages:         pages,
		Points:        points,
		BlindTable:    blindTable,
		Interrupted:   interrupted,
		Diagnostics:   diag,
	}, nil
}

// reportBudget spells it out when the request budget bottoms out.
//
// An exhausted budget is the most hidden kind of "was not scanned". The page cap and the depth
// cap are both reported explicitly; only running out of budget behaves like this: the client
// returns "the request budget is exhausted" for every request after that, the crawl records it
// as a fetch failure, and the reconnaissance and DOM detection find nothing at all --
// not one sentence mentions the budget the whole way through, and the final report still
// writes "no vulnerabilities found".
//
// This is the same class of problem as "blocked by the WAF", and that one has had its own
// report for a long time.
// ErrBudgetExhausted used to be returned only inside the client, and Remaining had not a
// single caller, which made this gate a mute gate.
//
// It matters more once the page cap has been raised: most sites burn through the budget before
// they hit the page cap, and without being told the user only sees "raising it did nothing"
// without knowing which one to raise.
func reportBudget(cfg *config.Config, cli *httpx.Client, sink Sink) {
	if cfg.MaxRequests <= 0 {
		return // no budget was set, so there is nothing to exhaust
	}
	left := cli.Remaining()
	if left > 0 {
		return
	}
	sink.Log("")
	sink.Log("Caution: the request budget (--max-requests %d) is exhausted, the scan stopped half way.",
		cfg.MaxRequests)
	sink.Log("      once the budget has bottomed out, the later injection point reconnaissance and DOM detection cannot send out any request,")
	sink.Log("      which means that part was not scanned at all -- you cannot conclude from this that they have no problem.")
	sink.Log("      this gate usually binds before --max-pages does; for fuller coverage raise it first.")
}

// reportFolds accounts honestly for the deliberate folds (not truncation): so that pages are not
// spent on parameter permutations of one and the same template, the faceted navigation and the
// value-routed URLs skipped some URLs that differ only in their parameter combination. The
// parameters on them are still tested, so this is said very lightly, and it is not put into the
// "truncated by a cap" section either -- mixing the two would send the user off to raise a cap
// that is not binding at all.
func reportFolds(cw *crawler.Crawler, sink Sink) {
	facet, route := cw.FacetSkipped(), cw.RouteCollapsed()
	if facet == 0 && route == 0 {
		return
	}
	sink.Log("")
	if facet > 0 {
		sink.Log("Note: in the faceted navigation %d URLs are only parameter permutations of pages already fetched, they were not fetched again so that pages are not spent on the same template (parameters on them are still tested).", facet)
	}
	if route > 0 {
		sink.Log("Note: in value-routed URLs (?page=/?mod=/?r= and the like) %d URLs exceeded the per-path value quota and were folded by the old rule, not fetched (their parameters are still tested).", route)
	}
}

// ledgerHostsShown / ledgerFoldsShown are how many hosts / fold shapes a Note line names at most.
const (
	ledgerHostsShown = 5
	ledgerFoldsShown = 3
)

// reportLedger turns the crawl ledger into a few "Note:" lines (not truncation, not part of
// Any()): why discovered URLs were not fetched, plus (only in a degenerate scan) the crawl
// health. When there is nothing to say it prints not one line.
//
// As with reportFolds, this only "says"; it changes no decision about what is fetched and what is not.
func reportLedger(d *report.Diagnostics, pages int, sink Sink) {
	if d == nil {
		return
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }

	if d.Fetch != nil && degenerateScan(d, pages) && (d.Fetch.Failures > 0 || pages <= 1 || d.NoUsablePage()) {
		s := fmt.Sprintf("Note: %d page fetches, %d of them got no response", d.Fetch.Attempts, d.Fetch.Failures)
		if len(d.Fetch.Errors) > 0 {
			var parts []string
			for _, e := range d.Fetch.Errors {
				parts = append(parts, fmt.Sprintf("%s %d times", failClassName(e.Class), e.Count))
			}
			s += ": " + strings.Join(parts, ", ")
		}
		s += "."
		lines = append(lines, s)
		if len(d.Fetch.Status) > 0 {
			var parts []string
			for _, st := range d.Fetch.Status {
				parts = append(parts, fmt.Sprintf("%s %d", st.Bucket, st.Count))
			}
			add("Note: the fetches that got a response, by status: %s.", strings.Join(parts, ", "))
		}
	}
	if c := d.Crawl; c != nil {
		if c.SigFolded > 0 {
			s := fmt.Sprintf("Note: folded by template: %d URLs belong to endpoint shapes that already had %d instances fetched (%d shapes), they were not fetched again (parameters on them are still tested)",
				c.SigFolded, crawler.MaxPagesPerEndpoint, c.SigFamilies)
			if c.FoldOverflow > 0 {
				// The shape table is full: the shape count and the ranking cover only the part inside the table, the total (the URL count above) is not lost.
				s += fmt.Sprintf("; the shape table is full, %d more folds could not be classified, the shape count and the ranking are lower bounds", c.FoldOverflow)
			}
			var tops []string
			for i, f := range c.TopFolds {
				if i >= ledgerFoldsShown {
					break
				}
				tops = append(tops, fmt.Sprintf("%s %d in all, e.g. %s", f.Shape, f.Count, f.Example))
			}
			if len(tops) > 0 {
				s += ". The most common: " + strings.Join(tops, "; ")
			}
			lines = append(lines, s+".")
		}
		if c.OutOfScope > 0 {
			var hs []string
			for i, h := range c.TopHosts {
				if i >= ledgerHostsShown {
					break
				}
				hs = append(hs, fmt.Sprintf("%s (%d)", h.Host, h.Count))
			}
			add("Note: the site links to %d URLs outside the authorised scope, they were not visited. The most common hosts: %s.", c.OutOfScope, strings.Join(hs, ", "))
			if len(c.SiblingHosts) > 0 {
				var sh []string
				for i, h := range c.SiblingHosts {
					if i >= ledgerHostsShown {
						break
					}
					sh = append(sh, fmt.Sprintf("%s (%d)", h.Host, h.Count))
				}
				add("      among them, the sibling hosts that belong to the same domain as the target: %s.", strings.Join(sh, ", "))
				add("      if they are within your authorisation too and you want to scan them as well, add --scope \"*.domain\" or list the specific hosts (a hint only, the scope is never widened automatically).")
			}
		}
		if c.Excluded > 0 {
			add("Note: %d URLs are on a host in scope, but were blocked by --exclude / --include rules and not visited.", c.Excluded)
		}
		if c.Dangerous > 0 {
			var ex []string
			for i, s := range c.DangerSamples {
				if i >= ledgerFoldsShown {
					break
				}
				ex = append(ex, fmt.Sprintf("%s [%s]", s.URL, s.Keyword))
			}
			add("Note: %d URLs matched a destructive keyword (logout, delete and the like) and were not visited under the read-only rule, e.g. %s.", c.Dangerous, strings.Join(ex, "; "))
		}
		if c.ReadOnlySkipped > 0 {
			ex := c.ReadOnlySamples
			if len(ex) > ledgerFoldsShown {
				ex = ex[:ledgerFoldsShown]
			}
			add("Note: %d write requests (POST forms, JSON endpoints) were not tested under the read-only rule, e.g. %s. To test them add --test-post, which submits data to the target.", c.ReadOnlySkipped, strings.Join(ex, "; "))
		}
		if c.LeftoverAtStop > 0 || c.LeftoverSeeds > 0 {
			add("Note: when the scan was interrupted, %d discovered URLs were still queued and never fetched (plus %d late seeds never processed).", c.LeftoverAtStop, c.LeftoverSeeds)
		}
	}
	if r := d.Render; r != nil {
		if r.Rendered > 0 {
			add("Note: the browser rendered %d pages (%d failed, %d timed out); during rendering the browser sent %d requests of its own, which bypass the rate limit and are not counted against --max-requests.",
				r.Rendered, r.Failed, r.Timeouts, r.BrowserRequests)
		}
		if r.StubRenders > 0 {
			add("Note: %d 3xx pages redirecting off-site were sent to the browser for rendering, and the browser follows them all the way off-site.", r.StubRenders)
		}
	}
	if len(lines) == 0 {
		return
	}
	sink.Log("")
	for _, l := range lines {
		sink.Log("%s", l)
	}
}

// failClassName is what a failure class is called on a Note line.
func failClassName(class string) string {
	switch class {
	case report.ErrClassDNS:
		return "domain resolution failed"
	case report.ErrClassRefused:
		return "connection refused"
	case report.ErrClassReset:
		return "connection reset by peer"
	case report.ErrClassTimeout:
		return "timeout"
	case report.ErrClassTLS:
		return "TLS handshake failed"
	case report.ErrClassBudget:
		return "the budget is exhausted"
	}
	return "other error"
}

// reportCaps explains the situation when a cap really did truncate the crawl.
//
// Without being told, that closing "no vulnerabilities found" is read as "this site is clean",
// while what actually happened is that the scanner only looked at part of it. The user needs to
// know whether to raise a cap and rescan.
func reportCaps(cfg *config.Config, cw *crawler.Crawler, hostsDropped int, sink Sink) {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, ppLimit := cw.PassiveCapped()
	_, jsQuota, jsUnread, jsLimit := cw.ScriptBudget()
	_, deepOver, deepLimit, deepShare := cw.DeepBudget()
	lateCapped := cw.LateSeedsCapped()
	wk := cw.WellKnownStats()
	wkDropped := wellKnownDropped(wk)
	adv := cw.CapAdvice() // the breakdown of which adjustable caps were reached; nil when none was
	if byPages == 0 && byDepth == 0 && hostDropped == 0 && hostsDropped == 0 &&
		ppDropped == 0 && jsQuota == 0 && jsUnread == 0 && deepOver == 0 &&
		lateCapped == 0 && wkDropped == 0 && wk.UnreadSitemaps == 0 {
		return
	}
	sink.Log("")
	// The heading has to match what actually happened. When only the script fetches failed, no
	// cap took effect at all, and saying "truncated by a cap" would send people off to raise a
	// cap -- that knob is not binding at all.
	capped := byPages > 0 || byDepth > 0 || hostDropped > 0 || hostsDropped > 0 ||
		ppDropped > 0 || jsQuota > 0 || deepOver > 0 || lateCapped > 0 ||
		wkDropped > 0 || wk.UnreadSitemaps > 0
	if capped {
		sink.Log("Caution: this crawl was truncated by a cap, the conclusion covers only what was fetched.")
	} else {
		sink.Log("Caution: some content could not be fetched, the conclusion covers only what was fetched.")
	}
	if byPages > 0 {
		sink.Log("      %d discovered URLs were not fetched because of the page cap (Max pages / --max-pages %d).", byPages, cfg.MaxPages)
	}
	if byDepth > 0 {
		sink.Log("      %d URLs were not expanded because of the depth cap (Crawl depth / --depth %d).", byDepth, cfg.MaxDepth)
	}
	if hostDropped > 0 {
		// The per-host page cap and the global page cap are two separate gates: raising the
		// latter has no effect on it, and without saying so separately the user would follow
		// the previous line and raise "Max pages", then find nothing changes at all.
		sink.Log("      %d URLs were not fetched because of the per-host page cap (Pages per host / --pages-per-host %d), mostly on: %s.",
			hostDropped, cw.MaxPagesPerHost, hostCapNames(hostCaps))
		sink.Log("      this gate and \"Max pages\" are two different things, raising \"Max pages\" has no effect on it.")
	}
	if hostsDropped > 0 {
		sink.Log("      after the wildcard expansion %d scannable hosts were not scanned at all because of the host count cap (--max-hosts).", hostsDropped)
		sink.Log("      which hosts exactly: the log of the host discovery stage named them, and the report's coverage.hosts_dropped_names has them too.")
	}
	if ppDropped > 0 {
		// This cap is not like the two above: a dropped endpoint does not exist at all, its
		// parameters are not registered as injection points either, which means that part of
		// the asset surface never entered view.
		sink.Log("      %d more distinct endpoints in the archives were dropped outright by the quota (--passive-endpoints %d).",
			ppDropped, ppLimit)
		sink.Log("      note that this one is heavier than the two above: a dropped endpoint does not even get its injection points registered,")
		sink.Log("      so that part of the asset surface never entered view this time -- and those old interfaces in")
		sink.Log("      the archives that nothing links to are exactly where findings come out most easily.")
		sink.Log("      the quota is derived from --max-requests, raise it to adopt more, or use")
		sink.Log("      --passive-endpoints to set it directly.")
	}
	// A script that was not read is not the same thing as a page that was not fetched. Dozens
	// of endpoints and hundreds of parameter names can be mined out of one bundle, and it
	// carries two further paths downward, the source map and the lazy chunks --
	// reading one script fewer loses a whole swathe of view, not one URL.
	//
	// The two causes are stated separately: hitting the quota calls for raising the budget,
	// while not being able to fetch it means that file is out of reach, and merging them into
	// one sentence would send people off to turn a knob that is not binding at all.
	if jsQuota > 0 {
		sink.Log("      %d more on-site scripts never got their turn to be read because of the quota (cap %d).", jsQuota, jsLimit)
		sink.Log("      scripts are the main hiding place of endpoints, reading one fewer loses a whole swathe of view;")
		sink.Log("      raising --max-requests widens this quota at the same time.")
	}
	if jsUnread > 0 {
		sink.Log("      %d more on-site scripts still could not be read after retries (timeout, blocked, or over the size cap).", jsUnread)
		sink.Log("      this has nothing to do with the quota, raising the budget will not help either; the endpoints inside them did not enter view this time.")
	}
	// Lazy chunks and source maps go through a different quota, which is not the same thing as
	// the entry script quota above: the entry script was read, but the chunks it references may
	// never have got their turn -- the route table and the interface calls are mostly in the chunks.
	if deepOver > 0 {
		sink.Log("      %d more lazy chunks or source maps were not fetched because of the deep-mining quota (global %d, at most %d per host).",
			deepOver, deepLimit, deepShare)
		sink.Log("      this number is an upper bound: it may include candidate URLs that never existed. The routes and interfaces inside the chunks that were not fetched did not enter view this time;")
		// The automatically derived global quota is 0.2% of the budget (30-300), and the per-host share defaults to 30; both can now be raised with options.
		sink.Log("      the automatic global quota is 0.2%% of the request budget (--max-requests) (30-300), and the per-host share defaults to %d; both can be raised separately with the options below.", crawler.DefaultDeepPerHost)
		if adv != nil {
			for _, l := range deepAdviceLines(adv.Deep) {
				sink.Log("%s", l)
			}
		}
	}
	// Archive seeds come in two waves: the ones that arrive during the crawl are queued, and
	// the ones that arrive only after the main crawl ends have a page budget of their own
	// (a quarter of Max pages). The ones held back in the second wave are named here, so nobody
	// assumes every archive URL was fetched.
	if lateCapped > 0 {
		sink.Log("      of the archive seeds that arrived after the main crawl ended, %d were not fetched because of the late seed page budget (a quarter of Max pages) or Pages per host.", lateCapped)
	}
	// robots.txt and sitemap are the entries the site lists in its own words, and adopting them has a cap (500, chosen round-robin by shape).
	if wkDropped > 0 || wk.UnreadSitemaps > 0 {
		targetDropped := wk.PoolDropped
		if wk.Candidates > wk.Adopted {
			targetDropped += wk.Candidates - wk.Adopted
		}
		if targetDropped > 0 {
			entryCap := crawler.DefaultSitemapEntries
			if adv != nil && adv.Sitemap != nil {
				entryCap = adv.Sitemap.Cap
			}
			sink.Log("      about %d more entries in the target site robots.txt / sitemap were not adopted (cap %d, chosen round-robin by shape).", targetDropped, entryCap)
			if adv != nil {
				if l := sitemapAdviceLine(adv.Sitemap); l != "" {
					sink.Log("%s", l)
				}
			}
		}
		if hostEntriesDropped := wk.HostCands - wk.HostSeeds; hostEntriesDropped > 0 {
			perHost, total := crawler.DefaultHostEntries, crawler.DefaultHostEntriesTotal
			if wk.HostQuota > 0 {
				perHost, total = wk.HostQuota, wk.HostTotalCap
			}
			sink.Log("      about %d more entries in the robots.txt / sitemap of the hosts discovered by the wildcard were not adopted (at most %d per host, at most %d in total, and the total is shrunk by the request budget as well).", hostEntriesDropped, perHost, total)
			if adv != nil {
				for _, l := range hostAdviceLines(adv.HostEntries) {
					sink.Log("%s", l)
				}
			}
		}
		if wk.UnreadSitemaps > 0 {
			sink.Log("      %d child sitemaps in the sitemap index were not read because of the read cap.", wk.UnreadSitemaps)
		}
	}
	if byPages > 0 || byDepth > 0 || hostDropped > 0 || lateCapped > 0 {
		sink.Log("      the URLs that were not fetched because of the page or depth cap still have their parameters registered as injection points, and those are tested.")
	}
	if capped {
		sink.Log("      for full coverage raise the matching cap and rescan, and mind the --max-requests %d master gate at the same time.", cfg.MaxRequests)
	}
}

// capDOMTargets truncates the DOM detection targets at the cap the caller gave; with a cap <= 0 it returns them unchanged.
//
// Why this gate is needed: the size of this round is worked out as "pages + endpoints with
// parameters", and a portal site was measured at more than three thousand six hundred targets,
// while every target has to be opened in the browser and taken through the full taint trace --
// that is several hours. Without a cap, both the command line and the UI could do nothing but
// wait out the whole round.
//
// Truncating has a price, so it has to be reported honestly: the part that was cut off counts
// as not covered this time, and nobody must be left thinking "no report means no problem".
func capDOMTargets(targets []scanner.DOMTarget, cap int, sink Sink) []scanner.DOMTarget {
	if cap <= 0 || len(targets) <= cap {
		return targets
	}
	sink.Log("Caution: there are %d DOM detection targets, and under the cap set this time only the first %d were tested.", len(targets), cap)
	sink.Log("      the other %d were not tested this time -- their verdict is blank, not that there is no problem.", len(targets)-cap)
	sink.Log("      for full coverage raise the DOM page cap (--dom-max-pages on the command line, the option of the same name in the UI).")
	return targets[:cap]
}

// protectDiscoveredHosts registers the hosts that discoverHosts appended to cfg.SeedURLs (from index from onward) as the scan target's own hosts.
// The client only registered the seeds that existed at New time, and the wildcard hosts found by liveness probing are appended later, so without
// this extra registration they would not enjoy the protection of "never enters the memory for 'the domain does not exist'".
func protectDiscoveredHosts(cli *httpx.Client, cfg *config.Config, from int) {
	if from >= 0 && from < len(cfg.SeedURLs) {
		cli.MarkAuthoritative(cfg.SeedURLs[from:]...)
	}
}

// reachableGadgetReads keeps only the pages where "this host really can be prototype-chain polluted".
//
// This condition is necessary. "Reading a key that was never set" is very common in scripts in
// itself -- that is default-value handling; only given that the prototype can be polluted does
// that position become an entry point the attacker controls.
// Without the condition it would spit out a pile of unexploitable positions for every site, and
// the noise would bury the one that is real.
//
// Measured on post.ch: in a one-megabyte bundle there were only two matches, and among them
// new Function(settings.variable...) was exactly the link in the chain that took several hours
// of digging by hand to find back then, and that actually went through to arbitrary code
// execution.
func reachableGadgetReads(cw *crawler.Crawler, sc *scanner.Scanner) map[string][]crawler.GadgetRead {
	all := cw.GadgetReads()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.GadgetRead{}
	for page, gs := range all {
		if !sc.PageHostPolluted(page) {
			continue
		}
		out[page] = gs
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// riskyMessageHandlers picks out the message handlers worth a human look.
//
// It keeps only the ones that "do not check the origin + have a dangerous sink". An outside
// site cannot post into one that does check the origin, and going through on one with no sink
// is useless anyway -- reporting either class is only noise.
func riskyMessageHandlers(cw *crawler.Crawler) map[string][]crawler.MessageHandler {
	all := cw.MessageHandlers()
	if len(all) == 0 {
		return nil
	}
	out := map[string][]crawler.MessageHandler{}
	for page, hs := range all {
		var keep []crawler.MessageHandler
		for _, h := range hs {
			if h.Risky() {
				keep = append(keep, h)
			}
		}
		if len(keep) > 0 {
			out[page] = keep
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// checkSession verifies the login credentials once before the scan starts.
//
// It does so by fetching the same URL twice: once with the credentials, once without. When the
// credentials really do take effect, the two pages that come back necessarily differ in their
// "login-state markers" -- the one with credentials has a logout link, the one without has a
// login form. No difference means the credentials did not work.
//
// Only the login-state markers are compared, not the length or a content hash: timestamps,
// random ids and ad slots are everywhere on a page, so two fetches were never going to be
// identical, and comparing by content would keep producing false positives.
func checkSession(ctx context.Context, cfg *config.Config, cli *httpx.Client, logf func(string, ...any)) scanner.SessionState {
	if strings.TrimSpace(cfg.Cookies) == "" || len(cfg.Targets) == 0 || ctx.Err() != nil {
		return scanner.SessionNone
	}
	target := cfg.Targets[0]

	// The login state cannot be read off a rate-limited error page, and comparing with it would only reach the false conclusion "the credentials did not take effect": treat it as not fetched and reach no conclusion.
	// Only the conclusion changes, not the requests: both requests are still sent as before (a rate limit on the first does not skip the second), and the judgement is made after both have come back.
	limited := false
	noteLimited := func(r *httpx.Response) {
		if r != nil && r.RateLimited && !limited {
			limited = true
			logf("could not verify the login credentials: the target is rate limiting (HTTP %d), what came back is not the real page. whether the credentials took effect is inconclusive, which does not mean they are valid.", r.Status)
		}
	}

	withCred, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
	if err != nil || withCred == nil || !withCred.IsHTML() {
		noteLimited(withCred)
		return scanner.SessionNone // if it cannot be fetched, reach no conclusion rather than frightening people for nothing
	}
	noteLimited(withCred)

	// Fetch the same URL once more, this time without the session.
	//
	// The Cookie in the configuration is "filled in only when the header is empty", so a
	// placeholder value that contains no session at all is put in beforehand and the filling
	// is skipped. That way it still goes through the same client --
	// the rate, the budget and the scope gates all take effect as before, and not one of them is bypassed.
	anon := &model.Request{Method: http.MethodGet, URL: target, Headers: http.Header{}}
	anon.Headers.Set("Cookie", "rscan=0")
	without, err := cli.Do(ctx, anon)
	if err != nil || without == nil || !without.IsHTML() {
		noteLimited(without)
		return scanner.SessionNone
	}
	noteLimited(without)
	if limited {
		return scanner.SessionNone
	}

	st := scanner.ClassifySession(withCred.Text(), without.Text())
	if w := scanner.SessionWarning(st); w != "" {
		logf("%s", w)
		logf("")
	} else if st == scanner.SessionActive {
		logf("the login credentials took effect, this scan covers the area behind the login.")
		logf("")
	}
	return st
}
