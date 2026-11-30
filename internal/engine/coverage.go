package engine

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/passive"
	"github.com/r1s1226/rscan/internal/report"
)

// This layer only "sees" and "says", it takes part in no decision to let something through or to
// truncate: everything it reads is a counter the gates were already keeping, and it changes
// neither which URLs get fetched nor which requests get sent.

// maxHostCapsKept is how many of the hosts that "lost the most pages" the record keeps at most.
const maxHostCapsKept = 8

// maxHostsDroppedKept is how many names of hosts that "went entirely unscanned because of the
// host-count cap" the record keeps at most.
// A wildcard expansion easily reaches several hundred hosts, and keeping a hundred is enough for
// the user to see which kind was lost; the real total is counted separately.
const maxHostsDroppedKept = 100

// The kinds of cap that can be reached, passed to CapNotifier. The UI builds the hint per kind
// itself (with the matching option name and current value), and the engine side is only in charge
// of saying "which gate was reached".
const (
	CapPages  = "pages"  // the global page cap
	CapHost   = "host"   // the single-host page cap
	CapBudget = "budget" // the request budget
)

// CapNotifier is an extension a Sink may choose to implement: it receives one notification the
// first time a given cap is reached.
//
// It is an optional interface rather than a method added to Sink so that the implementations
// already present in the command line and in the tests are left untouched -- a Sink that does not
// care changes nothing and still sees the same hints in the log.
type CapNotifier interface {
	CapHit(kind string)
}

// collectCoverage gathers how each cap truncated the scan into one record, and returns nil when
// not a single one got in the way.
//
// Returning nil is what keeps the command line's JSON report word for word identical to before
// when nothing was truncated.
// The web version needs to tell "genuinely not truncated" apart from "an old record", and it adds
// an all-zero one itself when it wraps up (see web.Scan.finish).
//
// hostsDropped is the number of hosts that went entirely unscanned because of the host-count cap,
// droppedNames are their host names (may be nil); the record keeps at most maxHostsDroppedKept of
// them, and hostsDropped is the authority on the total.
func collectCoverage(cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client, hostsDropped int, droppedNames []string) *report.Coverage {
	byPages, byDepth := cw.Capped()
	hostDropped, hostCaps := cw.HostCapped()
	ppDropped, _ := cw.PassiveCapped()
	_, jsQuota, jsUnread, _ := cw.ScriptBudget()
	_, deepOver, _, _ := cw.DeepBudget()
	wk := cw.WellKnownStats()

	cov := &report.Coverage{
		PagesCapped:      byPages,
		DepthCapped:      byDepth,
		HostPagesCapped:  hostDropped,
		HostsDropped:     hostsDropped,
		PassiveDropped:   ppDropped,
		ScriptsOverQuota: jsQuota,
		ScriptsUnread:    jsUnread,
		DeepOverQuota:    deepOver,
		LateSeedsCapped:  cw.LateSeedsCapped(),
		WellKnownDropped: wellKnownDropped(wk),
		SitemapsUnread:   wk.UnreadSitemaps,
		FacetSkipped:     cw.FacetSkipped(),
		RouteCollapsed:   cw.RouteCollapsed(),
		BudgetExhausted:  cfg.MaxRequests > 0 && cli.Remaining() <= 0,
	}
	// The breakdown of the adjustable caps that were reached: it is non-nil only when an existing
	// counter reached its cap, and it does not take part in Any(), so a scan that reached no cap
	// still has no coverage in its JSON report, word for word as before.
	cov.CapAdvice = cw.CapAdvice()
	if n := min(len(droppedNames), maxHostsDroppedKept); n > 0 {
		cov.HostsDroppedNames = append([]string(nil), droppedNames[:n]...)
	}
	for i, h := range hostCaps {
		if i >= maxHostCapsKept {
			break
		}
		cov.HostCaps = append(cov.HostCaps, report.HostCap{Host: h.Host, Dropped: h.Dropped})
	}
	// Only write the record when something really was truncated. Counts of deliberate folds (facet
	// navigation, value routing) are carried along only when there is a truncation at the same time:
	// on their own they are not written, because the command line's JSON report must stay word for
	// word identical to before when nothing was truncated (a script reading it treats "whether there
	// is a coverage item" as the flag that truncation happened). The folds themselves are still
	// accounted for in the log (reportFolds).
	if !cov.Any() {
		return nil
	}
	return cov
}

// withQueryProbeOff merges "which hosts had their DOM query string probe switched off for being
// blocked continuously" into the coverage record.
//
// This is a real coverage gap (on those hosts the round that "puts a taint on the query string for
// the page scripts to read" was left unfinished), so it counts as truncation: when cov is nil, a
// new record holding only this item is created. The list has already been sorted and capped by the
// scanner, and total is the total count.
// When no host was disabled it returns cov unchanged, so the command line JSON is word for word
// identical to before this item was added.
func withQueryProbeOff(cov *report.Coverage, names []string, total int) *report.Coverage {
	if total <= 0 && len(names) == 0 {
		return cov
	}
	if cov == nil {
		cov = &report.Coverage{}
	}
	cov.QueryProbeOffHosts = append([]string(nil), names...)
	cov.QueryProbeOffCount = max(total, len(names))
	return cov
}

// queryProbeReporter is the read-only view of "which hosts had their DOM query string round
// skipped" inside the scanner (so a test double is easy).
type queryProbeReporter interface {
	QueryProbeOffHosts() (names []string, total int)
}

// queryProbeCoverage merges the hosts whose query string probe was switched off into the record
// only when the DOM stage really did run (domRan).
//
// A lesson from real runs: the first version merged them unconditionally. With --no-dom, with a
// browser that will not start, with a scan interrupted before the DOM stage, or simply with the
// crawl stage's 429/403 pushing the counter to the threshold, no DOM query string probe was
// "switched off" at all, yet the record would grow an extra coverage key out of nowhere (its
// presence in the command line JSON means "truncated"), carrying along the assurance that
// "fragment probing continues as usual".
// Now, when the DOM stage did not run it returns cov unchanged (nil stays nil), word for word as
// before this item was added; and when it did run it reports only the hosts whose round really was
// skipped because the probe is disabled (see scanner.QueryProbeOffHosts).
func queryProbeCoverage(cov *report.Coverage, domRan bool, r queryProbeReporter) *report.Coverage {
	if !domRan || r == nil {
		return cov
	}
	names, total := r.QueryProbeOffHosts()
	return withQueryProbeOff(cov, names, total)
}

// failureShareForDiagnostics is the trigger line for the "share of fetch failures": when the
// failure count reaches 10% of the attempt count, the crawl health is worth writing into the
// command line JSON (a degenerate scan); occasional failures below it are not written.
const failureShareForDiagnostics = 10 // percentage

// collectDiagnostics takes the crawl ledger. The ledger is nothing but counts and bounded lists,
// and reading it sends no request and changes no result.
//
// Among the off-site links, hosts that belong to the same registrable domain as the target are
// listed separately as "sibling hosts", purely as a hint that the user may bring them in with
// --scope; the scope itself is never widened automatically because of it.
func collectDiagnostics(cfg *config.Config, cw *crawler.Crawler) *report.Diagnostics {
	return cw.Diagnostics(siblingPredicate(cfg))
}

// sharedHostingSuffixes are the "domain suffixes shared by many unrelated tenants":
// alice.github.io and bob.github.io both belong to github.io, yet they have two different owners,
// so that is no reason to treat them as "sibling hosts" and hint to the user that they be brought
// into the scan scope (that would amount to luring them into scanning somebody else's site).
// RegistrableDomain only knows a small handful of two-part suffixes and does not recognise these,
// so a list of the common shared hosting / platform suffixes is embedded here (the common entries
// of the PRIVATE section of the public suffix list).
// A shared suffix outside the list may still be taken for a sibling -- but it is only a hint, and
// the scope is never widened because of it.
var sharedHostingSuffixes = map[string]bool{
	"github.io": true, "githubusercontent.com": true, "gitlab.io": true, "bitbucket.io": true,
	"herokuapp.com": true, "herokudns.com": true, "amazonaws.com": true, "cloudfront.net": true,
	"azurewebsites.net": true, "azureedge.net": true, "cloudapp.net": true, "trafficmanager.net": true,
	"blob.core.windows.net": true, "windows.net": true, "appspot.com": true, "web.app": true,
	"firebaseapp.com": true, "netlify.app": true, "netlify.com": true, "vercel.app": true,
	"now.sh": true, "pages.dev": true, "workers.dev": true, "onrender.com": true, "fly.dev": true,
	"railway.app": true, "surge.sh": true, "glitch.me": true, "repl.co": true, "replit.app": true,
	"blogspot.com": true, "wordpress.com": true, "wixsite.com": true, "weebly.com": true,
	"tumblr.com": true, "myshopify.com": true, "shopifypreview.com": true, "squarespace.com": true,
	"ngrok.io": true, "ngrok-free.app": true, "elasticbeanstalk.com": true, "oraclecloud.com": true,
	"myqcloud.com": true, "aliyuncs.com": true, "vercel.dev": true, "deno.dev": true,
}

// siblingPredicate returns the test for "is this off-site host a sibling host of the target", that
// is, does it belong to the same registrable domain as one of the targets. An IP address has no
// registrable domain (RegistrableDomain reduces both 10.1.0.5 and 192.168.0.5 to 0.5), so it does
// not take part; and different tenants under a shared hosting suffix (github.io, herokuapp.com and
// the like, see sharedHostingSuffixes) are unrelated to each other, so they do not take part either.
func siblingPredicate(cfg *config.Config) func(host string) bool {
	isIP := func(h string) bool { return net.ParseIP(strings.Trim(h, "[]")) != nil }
	domains := map[string]bool{}
	for _, t := range cfg.Targets {
		if h := targetHost(t); h != "" && !isIP(h) {
			if d := passive.RegistrableDomain(h); !sharedHostingSuffixes[d] {
				domains[d] = true
			}
		}
	}
	return func(host string) bool {
		return !isIP(host) && domains[passive.RegistrableDomain(host)]
	}
}

// targetHost takes the hostname out of the way a target is written: it accepts https://a.b/x, a.b
// and *.a.b alike.
func targetHost(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	t = strings.TrimPrefix(t, "*.")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '@'); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.LastIndexByte(t, ':'); i >= 0 && !strings.Contains(t[i:], "]") {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// degenerateScan decides whether this is a degenerate scan: no more than 1 page was fetched, fetch
// failures are a tenth or more of the attempts, or not one normal page is among the responses that
// were fetched (all of them 3xx stubs redirecting off-site / blocked / failed, see
// Diagnostics.NoUsablePage).
// A degenerate scan is the easiest to read as "this site is clean", which is why the command line
// JSON attaches the ledger only then (a normal multi-page scan does not carry it).
//
// The third case ignores the page count: when an entry with a query string 302s to single sign-on,
// or when a batch of pages are all stubs redirecting to the same off-site host, neither the page
// count nor the endpoint count is zero, so counting only those would miss it (measured during
// review). Once the ledger is attached, report.Trustworthy / Warning judge by it.
func degenerateScan(d *report.Diagnostics, pages int) bool {
	if pages <= 1 || d.NoUsablePage() {
		return true
	}
	f := d.Fetch
	return f != nil && f.Attempts > 0 && f.Failures*100 >= f.Attempts*failureShareForDiagnostics
}

// diagnosticsWanted: whether the report (the command line JSON) should carry the ledger.
func diagnosticsWanted(d *report.Diagnostics, pages int, verbose bool) bool {
	if d == nil {
		return false
	}
	return verbose || degenerateScan(d, pages)
}

// wellKnownDropped is the number of robots.txt / sitemap entries that were not adopted because of
// the adoption cap.
// The candidates of the target source that were not picked, those dropped once the candidate pool
// was full, plus those not picked on the discovered-host side; all of them are upper bounds.
func wellKnownDropped(wk crawler.WellKnownStats) int {
	n := wk.PoolDropped
	if wk.Candidates > wk.Adopted {
		n += wk.Candidates - wk.Adopted
	}
	if wk.HostCands > wk.HostSeeds {
		n += wk.HostCands - wk.HostSeeds
	}
	return n
}

// watchInterval is the polling interval for watching the caps. The counters are all integers in
// memory, so one read costs almost nothing.
// It is a variable rather than a constant purely so the tests do not have to really wait two seconds.
var watchInterval = 2 * time.Second

// watchCaps watches each cap while the scan is running, and says a word the moment one is reached
// for the first time.
//
// The closing summary appears only when the scan ends, and one big scan runs for hours -- the page
// count or the budget was already stuck right at the start, yet the user only finds out at the very
// end that those hours were scanned for nothing.
// Each case is said once only, with no flooding; what is said matches the closing summary, it just
// comes earlier.
//
// A closed crawlDone means the crawl has already ended. After that, the page count and the
// single-host cap have already been explained by the closing summary, and saying it a second time
// (saying something like "newly discovered URLs will no longer be fetched", which no longer holds)
// only misleads; only the budget running out still needs watching, because reconnaissance and DOM
// detection are what eat the budget up after the crawl.
// Passing nil means there is no such thing as the crawl "ending" (used in the tests).
func watchCaps(ctx context.Context, done <-chan struct{}, crawlDone <-chan struct{},
	cfg *config.Config, cw *crawler.Crawler, cli *httpx.Client, sink Sink) {

	logf := sink.Log
	notify := func(kind string) {
		if n, ok := sink.(CapNotifier); ok {
			n.CapHit(kind)
		}
	}

	tick := time.NewTicker(watchInterval)
	defer tick.Stop()

	var saidPages, saidHost, saidBudget bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-tick.C:
		}
		select {
		case <-crawlDone:
			saidPages, saidHost = true, true
		default:
		}

		if !saidPages {
			if byPages, _ := cw.Capped(); byPages > 0 {
				saidPages = true
				logf("Hint: the page cap was reached (Max pages / --max-pages %d), newly discovered URLs will no longer be fetched.", cfg.MaxPages)
				logf("      the parameters on their URLs are still tested, but the links, forms and scripts inside those pages are no longer expanded.")
				logf("      want full coverage: stop, raise \"Max pages\" and rescan.")
				notify(CapPages)
			}
		}
		if !saidHost {
			if dropped, hosts := cw.HostCapped(); dropped > 0 {
				saidHost = true
				logf("Hint: a host has reached the single-host page cap (Pages per host / --pages-per-host %d), e.g. %s, further pages on those hosts will no longer be fetched.",
					cw.MaxPagesPerHost, hosts[0].Host)
				logf("      raising \"Max pages\" has no effect on this gate, you have to raise \"Pages per host\".")
				notify(CapHost)
			}
		}
		if !saidBudget && cfg.MaxRequests > 0 && cli.Remaining() <= 0 {
			saidBudget = true
			logf("Warning: the request budget (Request budget / --max-requests %d) is exhausted, the injection point reconnaissance after this cannot send any request.", cfg.MaxRequests)
			logf("      the \"no reflection\" shown in the progress log does not mean nothing reflects -- that part was never scanned at all.")
			logf("      want full coverage: stop, raise \"Request budget\" and rescan.")
			notify(CapBudget)
		}
		if saidPages && saidHost && saidBudget {
			return
		}
	}
}

// hostCapNames joins the few hosts that lost the most pages into one phrase, listing at most three.
func hostCapNames(hosts []crawler.HostCap) string {
	var parts []string
	for i, h := range hosts {
		if i >= 3 {
			break
		}
		parts = append(parts, h.Host)
	}
	out := strings.Join(parts, ", ")
	if len(hosts) > 3 {
		out += fmt.Sprintf(" and %d hosts in total", len(hosts))
	}
	return out
}
