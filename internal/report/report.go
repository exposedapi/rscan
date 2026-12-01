// Package report writes out the scan results.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/r1s1226/rscan/internal/model"
)

// Version is the tool's version number.
//
// Three sources, in order of priority:
//
//  1. the version number injected by the release pipeline with -ldflags -X;
//  2. the build info (see init): an install done with go install module@version picks up that
//     version; for a go build inside a git work tree, Go itself derives one from the nearest tag,
//     and appends +dirty when there are uncommitted changes;
//  3. with neither of those (source unpacked from a tar archive, say, with no VCS info) it is
//     0.0.0-dev.
//
// Item 2 is necessary rather than a nicety: go install does not go through the release pipeline, so
// it cannot get the value injected by -ldflags. Without it, someone who installs by following the
// README and runs rscan version sees 0.0.0-dev, when what they installed was plainly v1.0.0.
var Version = "0.0.0-dev"

func init() {
	if Version != "0.0.0-dev" {
		return // already injected, do not overwrite
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	// With no VCS info Go gives "(devel)"; in that case keep 0.0.0-dev.
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		Version = strings.TrimPrefix(v, "v")
	}
}

// Summary is the aggregate data for one scan.
type Summary struct {
	Requests        int64          `json:"requests"`
	Pages           int            `json:"pages"`
	Endpoints       int            `json:"endpoints"`
	InjectionPoints int            `json:"injection_points"`
	ReflectedPoints int64          `json:"reflected_points"`
	ProtectedPoints int64          `json:"protected_points"`
	PayloadsSent    int64          `json:"payloads_sent"`
	BrowserChecks   int64          `json:"browser_checks"`
	Blocked         int64          `json:"blocked_requests"`
	BySeverity      map[string]int `json:"by_severity"`
	ByKind          map[string]int `json:"by_kind"`
	ByConfidence    map[string]int `json:"by_confidence"`
	// Coverage records which caps truncated this scan; empty when nothing was truncated.
	//
	// The conclusion "no vulnerabilities found" holds only for the part that was scanned. Keeping a
	// structured record of "which gate bound, and how much went unseen" is what lets the UI tell the
	// user plainly which option to adjust, instead of making them hunt through text that flashed
	// past in the console.
	Coverage *Coverage `json:"coverage,omitempty"`
	// Diagnostics is the ledger of "why the result may be smaller than it looks": entry landing,
	// crawl health, where the discovered URLs went, how rendering fared. See Diagnostics.
	//
	// It is not Coverage and it does not enter Coverage.Any(): counts such as folds and off-site
	// links are non-zero in almost every scan, while a script reading the CLI JSON treats "whether
	// there is a coverage item" as the flag that truncation happened.
	// So in the CLI JSON it appears in only two situations: a degenerate scan (at most 1 page
	// fetched, fetch failures reaching a tenth, or not a single normal 2xx page among the fetched
	// responses, see NoUsablePage) and an explicit request from the user (--verbose-json); in a
	// normal multi-page scan the item does not exist, and the JSON is word for word what it was
	// before this field was added.
	// The web UI's history records carry it in every case.
	Diagnostics *Diagnostics `json:"diagnostics,omitempty"`
}

// Coverage is how each cap truncated one scan. A zero field means that gate did not bind.
type Coverage struct {
	// PagesCapped is the number of discovered URLs not fetched because of "Max pages".
	PagesCapped int `json:"pages_capped,omitempty"`
	// DepthCapped is the number of URLs not expanded because of "Crawl depth".
	DepthCapped int `json:"depth_capped,omitempty"`
	// HostPagesCapped is the number of URLs not fetched because of "Pages per host" (wildcard mode),
	// and HostCaps are the few hosts among them that lost the most. Raising "Max pages" does nothing
	// for this gate.
	HostPagesCapped int       `json:"host_pages_capped,omitempty"`
	HostCaps        []HostCap `json:"host_caps,omitempty"`
	// HostsDropped is the number of hosts not scanned at all, after wildcard expansion, because of
	// "Max hosts".
	HostsDropped int `json:"hosts_dropped,omitempty"`
	// HostsDroppedNames are the dropped hostnames among them (at most 100 listed, in the original
	// order of the liveness probe results), so the user knows which ones specifically went unscanned
	// rather than only a count. It is the detail behind HostsDropped, and HostsDropped is
	// authoritative for the number.
	HostsDroppedNames []string `json:"hosts_dropped_names,omitempty"`
	// PassiveDropped is the number of endpoints in the archives dropped outright by the endpoint
	// quota (derived from the request budget).
	PassiveDropped int `json:"passive_dropped,omitempty"`
	// ScriptsOverQuota is the number of on-site scripts that never got their turn to be read because
	// of the script quota (derived from the request budget).
	ScriptsOverQuota int `json:"scripts_over_quota,omitempty"`
	// ScriptsUnread is the number of scripts that still could not be read after retries; unrelated
	// to any cap, adjusting options will not help.
	ScriptsUnread int `json:"scripts_unread,omitempty"`
	// DeepOverQuota is the number of lazy chunks and source maps that never got their turn to be
	// fetched because of the deep-mining quota (the global cap is derived from the request budget,
	// with a per-host share and a cumulative-size gate on top of it).
	// It may include candidate URLs that never existed in the first place, so it is an upper bound.
	DeepOverQuota int `json:"deep_over_quota,omitempty"`
	// LateSeedsCapped is, among the archive seeds that arrived after the main crawl ended, the number
	// not fetched because of the "late seed budget" (a quarter of Max pages) or Pages per host. The
	// parameters on them are still registered as injection points.
	LateSeedsCapped int `json:"late_seeds_capped,omitempty"`
	// WellKnownDropped is the number of entries in robots.txt / sitemap not adopted because of the
	// adoption cap (500, already chosen round-robin by shape) (an upper bound, not deduplicated);
	// SitemapsUnread is the number of child sitemaps in the index not read because of the read cap.
	WellKnownDropped int `json:"well_known_dropped,omitempty"`
	SitemapsUnread   int `json:"sitemaps_unread,omitempty"`
	// FacetSkipped and RouteCollapsed are not "losses" but deliberate folds: URLs that differ only in
	// their parameter combination (faceted navigation, off by default) and values beyond the slot
	// count in value-routed URLs were not fetched again. Their parameters are still tested, so they
	// do not count as truncation (they do not enter Any()); they ride along in the record only when
	// there is truncation at the same time, and are not written when they stand alone.
	FacetSkipped   int `json:"facet_skipped,omitempty"`
	RouteCollapsed int `json:"route_collapsed,omitempty"`
	// BudgetExhausted true means the request budget is exhausted and the reconnaissance after that
	// point cannot send requests.
	BudgetExhausted bool `json:"budget_exhausted,omitempty"`
	// QueryProbeOffHosts are the hosts where cumulative blocking (429 rate limiting included) reached
	// the threshold, the DOM query string probe was switched off, pages really do exist, and this
	// round was therefore left undone or unfinished (at most 100 listed, already sorted; if hosts
	// beyond the tracking cap were merged, "*" sorts last).
	// Hosts where the DOM stage never ran, or where the switch went off but no page was affected, are
	// not among them. On these hosts the input sources that do not go through the server, fragments
	// and the like, are still tested; only this one round, "put the taint in the query string and let
	// the page's scripts read it", was left unfinished, which is a genuine gap in coverage.
	// QueryProbeOffCount is the total (authoritative when the list is truncated).
	QueryProbeOffHosts []string `json:"query_probe_off_hosts,omitempty"`
	QueryProbeOffCount int      `json:"query_probe_off_count,omitempty"`
	// CapAdvice is the detail of "which adjustable cap bound, and what to raise it to" (deep-mining
	// quota, robots/sitemap site entries); it is present only when the matching gate really reached
	// its ceiling; it does not enter Any(): it is only a conversion of the counts above.
	CapAdvice *CapAdvice `json:"cap_advice,omitempty"`
	// ---- the target is rate limiting (HTTP 429, or a 503 carrying Retry-After), see ratelimit.go ----
	// The scanner does not react to rate limiting in any way (it does not wait, does not retry, does not slow down, and the requests it sends are the same as before); these fields only record "rate limited" faithfully:
	// a rate-limited response carries none of the application's own output, so the matching probe is neither "no reflection" nor "protection holds".
	// They are carried only when the rate limiting is worth saying (see RateLimitNotable); a scan with no rate limiting adds not one new key to the JSON.
	//
	// RateLimitedRequests is the total number of rate-limited responses; RateLimitedHosts are the hosts refused most (at most 8).
	RateLimitedRequests int             `json:"rate_limited_requests,omitempty"`
	RateLimitedHosts    []RateLimitHost `json:"rate_limited_hosts,omitempty"`
	// ProbesInconclusive is the number of injection points left inconclusive by rate limiting
	// (injection points only, each counted at most once); AuxInconclusive is how many auxiliary
	// probes (param discovery / combo / stored / blind) reached no conclusion either -- a different
	// unit, so it is counted separately.
	ProbesInconclusive int `json:"probes_inconclusive,omitempty"`
	AuxInconclusive    int `json:"aux_inconclusive,omitempty"`
	// RateLimitedPages is how many page fetches were rate limited. Those pages are still registered
	// and still use up page quota (this is only a count); they led to no link and no parameter.
	// PassiveRateLimited is the number of rate-limited responses to queries against the archives /
	// passive intelligence sources (their behaviour is unchanged, this only counts them).
	RateLimitedPages   int `json:"rate_limited_pages,omitempty"`
	PassiveRateLimited int `json:"passive_rate_limited,omitempty"`
	// RateLimitSustained true means the rate limiting is not sporadic: some host was refused no fewer
	// than 20 times, or no fewer than 5 times and that is 5% or more of its responses, or almost no
	// page was fetched (at most 1) while the entry page itself was rate limited.
	RateLimitSustained bool `json:"rate_limit_sustained,omitempty"`
}

// CapAdvice writes down the adjustable caps that reached their ceiling and the suggested values; the
// coverage panel and the log name the options from it
// (--deep-fetches / --deep-per-host / --sitemap-entries / --host-entries / --host-entries-total).
// The suggested values are already clamped within the maximum the option allows; a Need* of 0 means
// that gate did not reach its ceiling.
type CapAdvice struct {
	Deep        *DeepAdvice        `json:"deep,omitempty"`
	Sitemap     *SitemapAdvice     `json:"sitemap,omitempty"`
	HostEntries *HostEntriesAdvice `json:"host_entries,omitempty"`
}

// DeepAdvice is the breakdown of the deep-mining quota.
type DeepAdvice struct {
	Limit      int `json:"limit"`                 // the global quota in effect this time
	HostShare  int `json:"host_share"`            // the per-host share in effect this time
	OverGlobal int `json:"over_global,omitempty"` // URLs held back by the global quota
	OverHost   int `json:"over_host,omitempty"`   // URLs held back by the per-host share
	OverBytes  int `json:"over_bytes,omitempty"`  // URLs held back by the cumulative size (no option to adjust)
	BytesCapMB int `json:"bytes_cap_mb,omitempty"`
	// NeedGlobal / NeedHost are the suggested --deep-fetches / --deep-per-host (already clamped
	// within the max value).
	NeedGlobal int `json:"need_global,omitempty"`
	NeedHost   int `json:"need_host,omitempty"`
	// MaxEffectiveGlobal is how far --deep-fetches can take effect under this run's request budget
	// (a tenth of the budget).
	MaxEffectiveGlobal int `json:"max_effective_global,omitempty"`
}

// SitemapAdvice is the breakdown of the target site robots/sitemap site entries.
type SitemapAdvice struct {
	Cap          int    `json:"cap"`                // the adoption cap in effect this time
	Need         int    `json:"need"`               // the cap needed to adopt them all (the candidate count, already clamped within the max value)
	MaxEffective int    `json:"max_effective"`      // how far --sitemap-entries can take effect under this run's page count / budget
	BoundBy      string `json:"bound_by,omitempty"` // whether "max_pages" or "max_requests" is what holds MaxEffective down
}

// HostEntriesAdvice is the breakdown of entries for the hosts a wildcard scan discovered.
type HostEntriesAdvice struct {
	PerHost        int `json:"per_host"`                   // the per-host cap in effect this time
	Total          int `json:"total"`                      // the total cap in effect this time
	PerHostDropped int `json:"per_host_dropped,omitempty"` // entries held back by the per-host cap
	TotalDropped   int `json:"total_dropped,omitempty"`    // entries held back by the total cap
	NeedPerHost    int `json:"need_per_host,omitempty"`    // the suggested --host-entries
	NeedTotal      int `json:"need_total,omitempty"`       // the suggested --host-entries-total
	// MaxEffectivePerHost is how far --host-entries can take effect under this run's "Pages per host"
	// (half of that page count); when NeedPerHost is larger than it, raising --host-entries alone
	// will not take full effect and Pages per host has to be raised at the same time. It is 0 when
	// there is no Pages per host limit.
	MaxEffectivePerHost int `json:"max_effective_per_host,omitempty"`
	// PerHostBoundByPages true means the per-host cap is held down by half of "Pages per host", so
	// adjusting --host-entries will not help.
	PerHostBoundByPages bool `json:"per_host_bound_by_pages,omitempty"`
	// MaxEffectiveTotal is how far --host-entries-total can take effect under this run's request
	// budget (a fiftieth of the budget).
	MaxEffectiveTotal int `json:"max_effective_total,omitempty"`
}

// HostCap is how many URLs one host lost to the per-host page cap.
type HostCap struct {
	Host    string `json:"host"`
	Dropped int    `json:"dropped"`
}

// Diagnostics gathers "why the things that were not seen were not seen" for one scan: counts and
// bounded lists only, no requests of its own, and it does not change the crawl result.
type Diagnostics struct {
	// Entry is the fetch outcome for the starting targets and the fed URLs (at most the first 16
	// recorded).
	Entry []EntryOutcome `json:"entry,omitempty"`
	// Fetch is crawl health: failures classified by cause, response statuses counted by bucket.
	Fetch *FetchHealth `json:"fetch,omitempty"`
	// Crawl is the ledger of "where the discovered URLs went": folds, off-site, dangerous skips, each
	// cap, and what was still queued when interrupted.
	Crawl *CrawlLedger `json:"crawl,omitempty"`
	// Render is the render ledger: how many pages were rendered, how many timed out, how many
	// requests the browser sent of its own. Empty when nothing was rendered.
	Render *RenderLedger `json:"render,omitempty"`
}

// bucketOffsiteRedirect / bucketBlockedResp are the two status bucket names in FetchHealth.Status
// that mean "never entered the site" (the same bucket names the crawler package keeps its ledger
// with; only these two are recognised here).
const (
	bucketOffsiteRedirect = "3xx_outscope"
	bucketBlockedResp     = "blocked"
)

// NoUsablePage judges whether the crawl got "not a single normal page": the crawl did produce
// results, but every response it got was either a 3xx stub redirecting outside the authorised scope
// or blocked by the WAF, and the rest were failures (or every single fetch failed) -- not one 2xx,
// 404 or similar response that "really reached the site". It returns false when the ledger is
// missing (nil) or when there is no crawl record.
//
// No matter how many "pages" such a scan fetched or how many endpoints it registered (an entry URL
// carrying a query string that 302s to single sign-on, for instance, has its stub page register an
// endpoint with parameters too), it has in fact looked at no page inside the site, and the closing
// sentence "no vulnerabilities found" proves nothing.
// Recognising only these two buckets is a deliberate narrowing: a page returning 401 / 403 / 404 /
// 5xx is also a response from the site, and the parameters on it are still tested.
func (d *Diagnostics) NoUsablePage() bool {
	if d == nil || d.Fetch == nil {
		return false
	}
	responses := 0
	for _, st := range d.Fetch.Status {
		if st.Count <= 0 {
			continue
		}
		if st.Bucket != bucketOffsiteRedirect && st.Bucket != bucketBlockedResp {
			return false
		}
		responses += st.Count
	}
	// With no response recorded at all, only "every fetch failed" counts as having got no normal
	// page; when the failures are a small part and the remaining fetches left no status behind (an
	// interrupted scan), no such verdict can be drawn.
	return responses > 0 || (d.Fetch.Failures > 0 && d.Fetch.Failures >= d.Fetch.Attempts)
}

// EntryOutcome is where one entry URL (a starting target or a fed URL) finally landed.
//
// Read-only: it is not a new source of seeds; an off-site Location is merely recorded to tell the
// user, and is never fetched.
type EntryOutcome struct {
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	FinalURL string `json:"final_url,omitempty"`
	// Redirect is the host the 3xx Location points at, filled in only when it is out of scope (and
	// the scan therefore could not enter the site).
	Redirect string `json:"redirect_host,omitempty"`
	// Class is the cause class of the fetch failure (ErrClassDNS and the like), or
	// ErrClassSkippedScope / ErrClassSkippedDangerous: this entry was never fetched at all.
	Class   string `json:"error_class,omitempty"`
	Error   string `json:"error,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
}

// Cause classes for a fetch failure.
const (
	ErrClassDNS     = "dns"
	ErrClassRefused = "refused"
	ErrClassReset   = "reset"
	ErrClassTimeout = "timeout"
	ErrClassTLS     = "tls"
	ErrClassBudget  = "budget"
	ErrClassOther   = "other"
	// The entry URL was never fetched at all (held at the door by the scope or by a destructive
	// keyword); appears only in EntryOutcome.Class.
	ErrClassSkippedScope     = "skipped_scope"
	ErrClassSkippedDangerous = "skipped_dangerous"
)

// FetchHealth is crawl health.
type FetchHealth struct {
	// Attempts is the number of page fetches (one may retry a few times internally), and Failures is
	// how many of those got no response at all.
	Attempts int `json:"attempts"`
	Failures int `json:"failures,omitempty"`
	// Errors is sorted by count from most to fewest, each class carrying its first example.
	Errors []ErrorClass `json:"errors,omitempty"`
	// Status buckets the fetches that got a response by status, listing only the non-zero buckets.
	Status []StatusCount `json:"status,omitempty"`
}

// ErrorClass is one class of fetch failure.
type ErrorClass struct {
	Class   string `json:"class"`
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

// StatusCount is the count for one status bucket (2xx_html / 2xx_nonhtml / 3xx_inscope /
// 3xx_outscope / 401_403 / 404 / other_4xx / 429 / 5xx / blocked / other).
type StatusCount struct {
	Bucket string `json:"bucket"`
	Count  int    `json:"count"`
}

// CrawlLedger records why discovered URLs were not fetched. Every count is a "number of URLs", not a
// number of fetches.
type CrawlLedger struct {
	// SigFolded is the number of URLs not fetched because the same endpoint shape already had its 3
	// instances and the later ones were folded; SigFamilies is the number of distinct endpoint
	// shapes that saw a fold; TopFolds are the few classes folded most (each with one example);
	// FoldOverflow is the number of folds that could not be classified because the shape table was
	// full (20,000) and were counted only in the total.
	SigFolded    int          `json:"sig_folded,omitempty"`
	SigFamilies  int          `json:"sig_families,omitempty"`
	TopFolds     []FoldFamily `json:"top_folds,omitempty"`
	FoldOverflow int          `json:"fold_overflow,omitempty"`
	// FacetSkipped / RouteCollapsed are the deliberate folds of faceted navigation and value-routed
	// URLs (as in Coverage).
	FacetSkipped   int `json:"facet_skipped,omitempty"`
	RouteCollapsed int `json:"route_collapsed,omitempty"`
	// OutOfScope is the number of distinct links pointing at hosts outside the authorised scope;
	// TopHosts are the few hosts with the most among them;
	// SiblingHosts are those among them that share a registrable domain with the target and that the
	// user may want to bring in with --scope (a hint only, the scope is never widened automatically);
	// HostsOverflow is the number of links that could not be classified after the host table filled
	// up (4096).
	OutOfScope    int         `json:"out_of_scope,omitempty"`
	TopHosts      []HostCount `json:"top_hosts,omitempty"`
	SiblingHosts  []HostCount `json:"sibling_hosts,omitempty"`
	HostsOverflow int         `json:"hosts_overflow,omitempty"`
	// Excluded is the number of distinct links whose host is in scope but which were blocked by
	// --exclude / --include;
	// NonHTTP is the number of distinct links that are not http(s) or cannot be parsed.
	Excluded int `json:"excluded,omitempty"`
	NonHTTP  int `json:"non_http,omitempty"`
	// Dangerous is the number of distinct links not visited because they matched a destructive
	// keyword (logout, delete and the like), with at most 20 samples attached.
	Dangerous     int               `json:"dangerous,omitempty"`
	DangerSamples []DangerousSample `json:"danger_samples,omitempty"`
	// ReadOnlySkipped is the number of distinct write requests (POST forms, JSON bodies) that were
	// not tested because the scan is read-only, with at most 20 samples attached.
	ReadOnlySkipped int      `json:"read_only_skipped,omitempty"`
	ReadOnlySamples []string `json:"read_only_samples,omitempty"`
	// The next few are the numbers of URLs held back by each cap, the same numbers as the
	// same-named fields in Coverage.
	PageCapped  int `json:"page_capped,omitempty"`
	DepthCapped int `json:"depth_capped,omitempty"`
	HostCapped  int `json:"host_capped,omitempty"`
	LateCapped  int `json:"late_capped,omitempty"`
	// LeftoverAtStop is the number of URLs already queued and not yet reached for fetching when the
	// scan was interrupted (at least this many);
	// LeftoverSeeds is the number of late seeds that had not yet passed the gates when interrupted.
	LeftoverAtStop int `json:"leftover_at_stop,omitempty"`
	LeftoverSeeds  int `json:"leftover_seeds,omitempty"`
}

// FoldFamily is one class of folded endpoint shape.
type FoldFamily struct {
	Shape   string `json:"shape"`
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

// HostCount is the number of distinct links on one host.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// NameCount is how many times one name appeared.
type NameCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// DangerousSample is one link skipped because of a dangerous keyword.
type DangerousSample struct {
	URL     string `json:"url"`
	Keyword string `json:"keyword"`
}

// RenderLedger is the ledger of browser rendering. The requests the browser sends of its own do not
// go through the HTTP client's rate limit or the --max-requests budget, so they are counted
// separately here, lest the user think --rate holds all the traffic down.
type RenderLedger struct {
	Rendered int `json:"pages_rendered,omitempty"`
	Failed   int `json:"render_failed,omitempty"`
	Timeouts int `json:"render_timeouts,omitempty"`
	// DialogStalls / RequestCapHits / LinkCapHits are filled in by the runtime render path (this
	// package only reserves the slots).
	DialogStalls   int `json:"dialog_stalls,omitempty"`
	RequestCapHits int `json:"request_cap_hits,omitempty"`
	LinkCapHits    int `json:"link_cap_hits,omitempty"`
	// FallbackParses / FallbackTruncated / DroppedForms correspond to the downgrades and drops in the
	// page extraction stage, and are likewise filled in elsewhere.
	FallbackParses    int `json:"fallback_parses,omitempty"`
	FallbackTruncated int `json:"fallback_truncated,omitempty"`
	DroppedForms      int `json:"dropped_forms,omitempty"`
	// BrowserRequests is the number of browser requests captured during rendering, not counted
	// against --max-requests.
	BrowserRequests int `json:"browser_requests_seen,omitempty"`
	// RuntimeLeadsNonGet is the number of non-GET call leads found at page runtime, and
	// RuntimeLeadNames are the few most common names among them.
	RuntimeLeadsNonGet int         `json:"runtime_leads_nonget,omitempty"`
	RuntimeLeadNames   []NameCount `json:"runtime_lead_names,omitempty"`
	// StubRenders is the number of "3xx stubs redirecting off-site" sent into the browser: the
	// browser follows them all the way off-site.
	// StubSkipped is the number of stubs of the same kind skipped, not rendered, by configuration.
	StubRenders int `json:"offsite_stub_renders,omitempty"`
	StubSkipped int `json:"offsite_stub_skipped,omitempty"`
}

// Any reports whether any one cap really bound.
func (c *Coverage) Any() bool {
	return c != nil && (c.PagesCapped > 0 || c.DepthCapped > 0 || c.HostPagesCapped > 0 ||
		c.HostsDropped > 0 || c.PassiveDropped > 0 || c.ScriptsOverQuota > 0 ||
		c.ScriptsUnread > 0 || c.DeepOverQuota > 0 || c.LateSeedsCapped > 0 ||
		c.WellKnownDropped > 0 || c.SitemapsUnread > 0 || c.BudgetExhausted ||
		c.QueryProbeOffCount > 0 || len(c.QueryProbeOffHosts) > 0 || c.RateLimitNotable())
}

// Report is the complete scan report.
type Report struct {
	Tool      string    `json:"tool"`
	Version   string    `json:"version"`
	StartedAt time.Time `json:"started_at"`
	Duration  string    `json:"duration"`
	Targets   []string  `json:"targets"`
	// Techs are the identified technologies and the evidence behind each verdict.
	// Writing them into the report is useful: it explains how some endpoints came to be found, and it
	// also makes it easy to review whether the verdict is reasonable.
	Techs    map[string]string `json:"technologies,omitempty"`
	Summary  Summary           `json:"summary"`
	Findings []*model.Finding  `json:"findings"`
}

// Build aggregates the scan results into a report.
func Build(targets []string, started time.Time, findings []*model.Finding, s Summary) *Report {
	s.BySeverity = countBy(findings, func(f *model.Finding) string { return string(f.Severity) })
	s.ByKind = countBy(findings, func(f *model.Finding) string { return string(f.Kind) })
	s.ByConfidence = countBy(findings, func(f *model.Finding) string { return string(f.Confidence) })

	sorted := append([]*model.Finding(nil), findings...)
	model.SortFindings(sorted)

	return &Report{
		Tool:      "rscan",
		Version:   Version,
		StartedAt: started,
		Duration:  time.Since(started).Round(time.Second).String(),
		Targets:   targets,
		Summary:   s,
		Findings:  sorted,
	}
}

func countBy(fs []*model.Finding, key func(*model.Finding) string) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[key(f)]++
	}
	return out
}

// WriteJSON writes the JSON report, for CI pipelines and security platforms to consume.
func (r *Report) WriteJSON(path string) error {
	if err := ensureDir(path); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	// The report carries payloads verbatim, so HTML escaping has to be off for them to stay
	// readable, and it also guarantees that a payload copied out can be used to reproduce the
	// finding directly.
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

func ensureDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}

// HasBlocking judges whether a vulnerability at or above the given severity exists, for gating CI.
func (r *Report) HasBlocking(min model.Severity) bool {
	rank := map[model.Severity]int{
		model.SevCritical: 0, model.SevHigh: 1, model.SevMedium: 2,
		model.SevLow: 3, model.SevInfo: 4,
	}
	threshold, ok := rank[min]
	if !ok {
		return false
	}
	for _, f := range r.Findings {
		if rank[f.Severity] <= threshold {
			return true
		}
	}
	return false
}

// WriteText writes the results to the terminal in compact text form.
func (r *Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "\nscan complete, took %s\n", r.Duration)
	fmt.Fprintf(w, "  total requests %d  pages %d  endpoints %d  injection points %d\n",
		r.Summary.Requests, r.Summary.Pages, r.Summary.Endpoints, r.Summary.InjectionPoints)
	if len(r.Techs) > 0 {
		fmt.Fprintf(w, "  identified technologies: %s\n", strings.Join(SortedKeys2(r.Techs), ", "))
	}
	fmt.Fprintf(w, "  %d reflections exist, of which protection holds on %d; %d payloads sent, %d browser verifications\n",
		r.Summary.ReflectedPoints, r.Summary.ProtectedPoints,
		r.Summary.PayloadsSent, r.Summary.BrowserChecks)

	if warn := r.Warning(); warn != "" {
		fmt.Fprintf(w, "\n%s\n", warn)
	}
	note := r.RateLimitNote()
	if note != "" {
		fmt.Fprintf(w, "\n%s\n", note)
	}

	if len(r.Findings) == 0 {
		if r.Trustworthy() {
			if note != "" {
				// Rate limiting was hit but the gap is not large: the conclusion is still
				// trustworthy, it just cannot print a bare "No XSS vulnerabilities found".
				fmt.Fprintf(w, "\nNo XSS vulnerabilities found (except the rate limited and inconclusive parts, see the notes above).\n")
			} else {
				fmt.Fprintf(w, "\nNo XSS vulnerabilities found.\n")
			}
		} else {
			fmt.Fprintf(w, "\nno usable result. Until the problems above are fixed, this scan proves nothing.\n")
		}
		return
	}

	fmt.Fprintf(w, "\n%d vulnerabilities found in all:", len(r.Findings))
	for _, sev := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow} {
		if n := r.Summary.BySeverity[string(sev)]; n > 0 {
			fmt.Fprintf(w, "  %s %d", severityLabel(sev), n)
		}
	}
	fmt.Fprintln(w)

	for i, f := range r.Findings {
		fmt.Fprintf(w, "\n%d. [%s / %s] %s\n", i+1, severityLabel(f.Severity), kindLabel(f.Kind), f.URL)
		fmt.Fprintf(w, "   parameter: %s (%s)   context: %s   confidence: %s\n",
			f.Param, locationLabel(f.Location), contextLabel(f.Context), confidenceLabel(f.Confidence))
		if f.TriggerURL != "" && f.TriggerURL != f.URL {
			fmt.Fprintf(w, "   trigger page: %s\n", f.TriggerURL)
		}

		// A cross-host redirect has to be written out.
		//
		// The URL on the line above is the one we requested, while the target may 301 to another
		// site, and that is where the data flow was observed. Without spelling this out, filing a
		// bounty from this report means filing it against the wrong project -- measured in practice,
		// one article on blogs.bing.com 301s straight to azure.microsoft.com.
		if f.FinalURL != "" {
			fmt.Fprintf(w, "   Caution: this URL redirected to another host, the problem actually lies at: %s\n", f.FinalURL)
		}
		if f.DOMSink != "" {
			fmt.Fprintf(w, "   data flow: %s -> %s\n", f.DOMSource, f.DOMSink)
		}
		if f.Kept != "" {
			fmt.Fprintf(w, "   chars kept: %s\n", f.Kept)
		}
		if f.Filtered != "" {
			fmt.Fprintf(w, "   filtered:   %s\n", f.Filtered)
		}
		if f.Payload != "" {
			fmt.Fprintf(w, "   verified payload: %s\n", truncate(f.Payload, 120))
		}
		if len(f.Suggested) > 0 {
			fmt.Fprintf(w, "   verify by hand (the scanner did not send these):\n")
			for _, sg := range f.Suggested {
				fmt.Fprintf(w, "     %s\n", truncate(sg, 110))
			}
		}
		if f.ProbeURL != "" {
			fmt.Fprintf(w, "   probe URL: %s\n", truncate(f.ProbeURL, 160))
		}
		fmt.Fprintf(w, "   fix: %s\n", f.Remediation)
	}
	fmt.Fprintln(w)
}

// truncate clips by bytes, but never cuts a multi-byte character in half
// (when a URL or an error message in the report contains Chinese or an IDN hostname, cutting in the
// middle would emit garbage bytes).
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func severityLabel(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return "Critical"
	case model.SevHigh:
		return "High"
	case model.SevMedium:
		return "Medium"
	case model.SevLow:
		return "Low"
	}
	return "Info"
}

func kindLabel(k model.XSSKind) string {
	switch k {
	case model.KindReflected:
		return "Reflected"
	case model.KindStored:
		return "Stored"
	case model.KindDOM:
		return "DOM"
	}
	return string(k)
}

func confidenceLabel(c model.Confidence) string {
	switch c {
	case model.ConfConfirmed:
		return "execution confirmed"
	case model.ConfProbable:
		return "probable"
	case model.ConfInjectable:
		return "injectable (no payload sent)"
	case model.ConfPossible:
		return "possible"
	}
	return string(c)
}

// locationLabel gives the parameter location a readable display name.
//
// It used to print the enum value directly. For query/path that was still just about readable, but
// every DOM-type source used to land on fragment, so the report would read "parameter localStorage
// (fragment)" -- self-contradictory, localStorage is not on the URL at all. Take a report like that
// to a bounty programme and the reviewer's very first thought is whether the submitter had
// understood the situation.
func locationLabel(l model.ParamLocation) string {
	m := map[model.ParamLocation]string{
		model.LocQuery:    "query parameter",
		model.LocForm:     "form field",
		model.LocJSON:     "JSON field",
		model.LocMulti:    "multipart field",
		model.LocHeader:   "request header",
		model.LocCookie:   "Cookie",
		model.LocPath:     "URL path",
		model.LocFragment: "URL fragment",
		model.LocBrowser:  "browser-side source",
	}
	if v, ok := m[l]; ok {
		return v
	}
	return string(l)
}

func contextLabel(c model.Context) string {
	m := map[model.Context]string{
		model.CtxHTMLText:      "HTML text",
		model.CtxHTMLComment:   "HTML comment",
		model.CtxAttrDouble:    "double-quoted attribute",
		model.CtxAttrSingle:    "single-quoted attribute",
		model.CtxAttrUnquoted:  "unquoted attribute",
		model.CtxAttrName:      "attribute name",
		model.CtxTagName:       "tag name",
		model.CtxURLAttr:       "URL attribute",
		model.CtxEventHandler:  "event handler",
		model.CtxScriptString:  "JS string",
		model.CtxScriptTmpl:    "template literal",
		model.CtxScriptRegex:   "regex literal",
		model.CtxScriptBlock:   "script block",
		model.CtxScriptComment: "script comment",
		model.CtxScriptData:    "script data block (not executed)",
		model.CtxStyleBlock:    "style block",
		model.CtxRCDATA:        "RCDATA",
		model.CtxUnknown:       "client-side render",
	}
	if v, ok := m[c]; ok {
		return v
	}
	return string(c)
}

// SortedKeys returns the map keys sorted, so the report is reproducible.
func SortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pageOnly judges whether this scan fetched nothing but the entry: at most 1 page, and not one
// endpoint with parameters.
//
// A path-segment injection point is not "surface actually tested": as soon as one page is fetched
// the path segment registers an injection point (on by default), so the old condition "zero
// injection points" never held under the default configuration -- a scan whose entry 302s to single
// sign-on and fetches one empty redirect page still walked all the way to "No XSS vulnerabilities
// found".
func (s Summary) pageOnly() bool {
	return s.Pages <= 1 && s.Endpoints == 0
}

// entryOnly judges whether this scan really looked at the site: only the entry was fetched
// (pageOnly), or not a single normal page is among the fetched responses (Diagnostics.NoUsablePage:
// all off-site redirect stubs / blocked / failed).
//
// The second case ignores the page and endpoint counts: when the entry URL carries a query string
// and 302s off-site, the stub page registers an endpoint with parameters as well (1 page, 1
// endpoint), and when a heap of pages are all stubs redirecting to the same single sign-on the page
// count is more than 1 too -- counting pages and endpoints alone, both shapes would end with
// "No XSS vulnerabilities found" (verified on review).
func (s Summary) entryOnly() bool {
	return s.pageOnly() || s.Diagnostics.NoUsablePage()
}

// Trustworthy judges whether this scan's conclusion can be trusted.
//
// When it cannot, "no vulnerabilities found" must never be said -- that sentence is read as "the
// target is safe", when the truth is that the scanner never managed a proper look at all. Handing
// out a false verdict of safety is far more dangerous than erroring out: an error at least makes
// someone go and check, a false verdict of safety does not.
//
// A scan that fetched only the entry page and has no endpoint with parameters is equally
// untrustworthy (see entryOnly), and so is a scan with not a single normal page among the fetched
// responses (its ledger travels with the report, see Summary.Diagnostics).
// The only callers are WriteText and the HTML report template, and both use it only to decide how
// the closing sentence reads; it does not affect the exit code (the exit code looks only at
// --fail-on and HasBlocking): a script gating on the exit code behaves exactly as before, what
// changes is only the closing sentence of the text / HTML report, plus the one extra diagnostics
// item the JSON carries for scans of this kind.
func (r *Report) Trustworthy() bool {
	s := r.Summary
	return s.Blocked == 0 && s.Pages > 0 && s.InjectionPoints > 0 && !s.entryOnly() && !s.rateLimitLarge()
}

// Warning returns the problems the user needs to be alerted to, and an empty string when there is no
// problem.
func (r *Report) Warning() string {
	s := r.Summary
	switch {
	case s.Pages == 0 && s.Coverage.RateLimitNotable() && s.Coverage.RateLimitedRequests > 0 &&
		(s.Blocked == 0 || s.rateLimitDominates()):
		// Not a single page was fetched and the target is rate limiting (HTTP 429): the cause is the
		// rate limiting, not an unreachable target and not the target's WAF taking notice -- do not
		// point the user in the wrong direction. A 429 that is short and has no title is judged
		// "blocked" as well, so this case comes before the "blocked" one.
		return "the scan could not proceed: not a single page was fetched, the target is rate limiting (HTTP 429), the target is not unreachable.\n" + s.Coverage.RateLimitText()
	case s.Blocked > 0 && s.Pages == 0:
		return fmt.Sprintf("the scan could not proceed: %d requests were blocked by the WAF, not a single page was fetched.\n"+
			"  this is not \"the target is safe\", it is \"the scanner was never let in\".\n"+
			"  try: lower the rate --rate 2, supply a valid session --cookie, or send from an allowed source IP instead.", s.Blocked)
	case s.Blocked > 0:
		return fmt.Sprintf("Caution: %d requests were blocked by the WAF, the blocked part was not scanned.\n"+
			"  this result covers only the part that could be reached normally, and is no basis for concluding that the rest has no problem.", s.Blocked)
	case s.Pages == 0:
		return "the scan could not proceed: not a single page was fetched. Check that the target is reachable and that the scope is configured correctly." + noPageCause(s.Diagnostics)
	case s.rateLimitLarge():
		// The share that went unseen because of the target's rate limiting is large (see
		// rateLimitLarge): name it on its own, and Trustworthy is false.
		return s.Coverage.RateLimitText()
	case s.entryOnly():
		return s.entryOnlyWarning()
	case s.InjectionPoints == 0:
		return fmt.Sprintf("Caution: %d pages were fetched, but no injectable parameter was found.\n"+
			"  the target may be a purely static site, or its entry points may be hidden in front-end scripts the crawler could not find.\n"+
			"  try: raise the depth --depth 5, or feed a known URL list in directly with --url-file.", s.Pages)
	}
	return ""
}

// entryOnlyWarning is what an entryOnly scan should say.
func (s Summary) entryOnlyWarning() string {
	d := s.Diagnostics
	if !s.pageOnly() {
		// More than one page / an endpoint with parameters, and yet not a single normal page was
		// obtained (reaching here means NoUsablePage).
		return s.noUsablePageWarning()
	}
	// Only the entry page was fetched and it led to not one link with parameters. The several shapes
	// have to be said apart, ordered by how hard the evidence is:
	// the entry was redirected away (single sign-on / an off-site domain) or returned an error, so
	// the scan never entered the site;
	// the scan was interrupted / the request budget ran out, so it never got any further;
	// it was truncated by the page / depth cap;
	// and only last comes the API host -- a blank root that links out to not one of its real
	// endpoints.
	// That is a different thing from "it crawled around and found no parameter"; conflating them
	// would make the user think raising the depth would fix it.
	if msg := entryCause(d); msg != "" {
		return msg
	}
	if msg := s.stoppedCause(); msg != "" {
		return msg
	}
	if c := s.Coverage; c != nil && (c.PagesCapped > 0 || c.DepthCapped > 0) {
		return "Caution: the crawl was truncated by a cap at the entry page, the conclusion covers only that one page.\n" +
			"  follow the hints in the coverage notice, raise the matching cap (--max-pages / --depth) and scan again."
	}
	return "Caution: only the entry page was fetched, it led to no link at all and to no endpoint with parameters.\n" +
		"  this is the classic shape of an API-only host -- the root returns nothing, the endpoints are called by a front end elsewhere,\n" +
		"  it links out to nothing itself, and leaves no footprint in the archives either. a larger depth will not help.\n" +
		"  try: feed known API URLs in directly with --url-file; or add --scope \"*.apex-domain\",\n" +
		"  to bring in the sibling subdomains that call it, and mine the API paths out of those sites' front-end scripts."
}

// stoppedCause: returns an explanation when the scan was interrupted or truncated by the request
// budget (rather than running to its natural end with only the entry page left); otherwise it
// returns an empty string.
//
// An interrupted scan has a ledger for both the queued URLs and the exhausted budget
// (LeftoverAtStop / BudgetExhausted), and saying "API-only host / a larger depth will not help" at
// that point is simply wrong -- what is called for is letting it run to the end, or raising
// --max-requests.
func (s Summary) stoppedCause() string {
	var parts []string
	if c := s.Diagnostics; c != nil && c.Crawl != nil && (c.Crawl.LeftoverAtStop > 0 || c.Crawl.LeftoverSeeds > 0) {
		parts = append(parts, fmt.Sprintf("Caution: the scan was interrupted right after the entry page, %d discovered URLs were still queued and never fetched,\n"+
			"  the conclusion covers only that one entry page. this is not \"the site is fine\", let the scan run to the end before reading it.", c.Crawl.LeftoverAtStop))
	}
	if s.Coverage != nil && s.Coverage.BudgetExhausted {
		parts = append(parts, "Caution: the request budget (--max-requests) is exhausted, and the scan was most likely truncated by it near the entry page,\n"+
			"  the conclusion covers only that one entry page. this is not \"the site is fine\", raise --max-requests and scan again.")
	}
	return strings.Join(parts, "\n")
}

// noUsablePageWarning: pages were fetched (endpoints were even registered), but every response the
// crawl got was an off-site redirect stub / blocked / failed.
func (s Summary) noUsablePageWarning() string {
	d := s.Diagnostics
	var mix []string
	for _, st := range d.Fetch.Status {
		if st.Count <= 0 {
			continue
		}
		name := "blocked by the WAF"
		if st.Bucket == bucketOffsiteRedirect {
			name = "off-site redirect"
		}
		mix = append(mix, fmt.Sprintf("%s %d times", name, st.Count))
	}
	if d.Fetch.Failures > 0 {
		mix = append(mix, fmt.Sprintf("got no response %d times", d.Fetch.Failures))
	}
	msg := fmt.Sprintf("Caution: of the %d pages fetched, not one was a normal page of the site (%s); the scan never got inside.\n"+
		"  this is not \"the site is fine\", the scanner could not get in -- not a single page inside the site was ever scanned.",
		s.Pages, strings.Join(mix, ", "))
	for _, e := range d.Entry {
		if e.Redirect != "" {
			msg += fmt.Sprintf("\n  entry %d -> %s (out of scope). if %s is within the authorised scope, add --scope \"%s\" and scan again; if it is single sign-on, a valid session is needed too, --cookie.\n"+
				"  (entry: %s)", e.Status, e.Redirect, e.Redirect, e.Redirect, truncate(e.URL, 120))
			break
		}
	}
	if c := s.stoppedCause(); c != "" {
		msg += "\n" + c
	}
	return msg
}

// errClassLabel is the display name of a failure cause class, keeping the English class name in
// parentheses so it can be matched against the JSON.
func errClassLabel(c string) string {
	switch c {
	case ErrClassDNS:
		return "domain resolution failed (dns)"
	case ErrClassRefused:
		return "connection refused (refused)"
	case ErrClassReset:
		return "connection reset by peer (reset)"
	case ErrClassTimeout:
		return "connect or response timeout (timeout)"
	case ErrClassTLS:
		return "TLS handshake failed (tls)"
	case ErrClassBudget:
		return "the request budget is exhausted (budget)"
	case ErrClassSkippedScope:
		return "the entry URL is outside the scope (skipped_scope)"
	case ErrClassSkippedDangerous:
		return "the entry URL matched a destructive-action keyword (skipped_dangerous)"
	}
	return "other network error (other)"
}

// errClassAdvice gives each class of failure one sentence on what to do next.
func errClassAdvice(c string) string {
	switch c {
	case ErrClassDNS:
		return "check the spelling of the domain, and that this machine's DNS / proxy can resolve it."
	case ErrClassRefused:
		return "the port is not open or the firewall refused it; check that the protocol (http / https) and the port are written correctly."
	case ErrClassReset, ErrClassTimeout:
		return "the target, or the WAF in front of it, dropped the connection / did not respond; you can lower the rate --rate 2, and check that the source IP is not restricted."
	case ErrClassTLS:
		return "check whether that port speaks https or http."
	case ErrClassBudget:
		return "the request budget ran out before the crawl even began; raise --max-requests."
	case ErrClassSkippedScope:
		return "check whether --scope / --exclude / --include have excluded the entry itself."
	case ErrClassSkippedDangerous:
		return "the entry path or query string carries a keyword of the logout / delete kind, and is not visited under the read-only rule."
	}
	return ""
}

// noPageCause names the main cause of the fetch failures in a 0-page scan (when there is a ledger),
// and returns an empty string when there is nothing to say.
func noPageCause(d *Diagnostics) string {
	if d == nil {
		return ""
	}
	// "the entry was blocked at the door so no request was sent" holds only when every entry was
	// blocked. As soon as one entry really did send a request (it has a failure cause, a status code,
	// or was blocked), the main cause should be read from the fetch failures -- when the target
	// refuses connections, a few off-site seeds tucked into --url-file must not steal that
	// conclusion (verified on review).
	var skipped *EntryOutcome
	fetched := false
	for i := range d.Entry {
		e := &d.Entry[i]
		if e.Class == ErrClassSkippedScope || e.Class == ErrClassSkippedDangerous {
			if skipped == nil {
				skipped = e
			}
			continue
		}
		fetched = true
	}
	if skipped != nil && !fetched {
		return "\n  cause: " + errClassLabel(skipped.Class) + ", so no request was sent.\n  " + errClassAdvice(skipped.Class)
	}
	if d.Fetch == nil || len(d.Fetch.Errors) == 0 {
		return ""
	}
	top := d.Fetch.Errors[0]
	msg := fmt.Sprintf("\n  main cause: %s, %d times in all", errClassLabel(top.Class), top.Count)
	if top.Example != "" {
		msg += "; e.g. " + truncate(top.Example, 160)
	}
	if a := errClassAdvice(top.Class); a != "" {
		msg += "\n  " + a
	}
	return msg
}

// entryCause explains where the entry landed in a scan that "fetched only the entry page", and
// returns an empty string when there is nothing to say.
func entryCause(d *Diagnostics) string {
	if d == nil || len(d.Entry) == 0 {
		return ""
	}
	for _, e := range d.Entry {
		if e.Redirect != "" {
			return fmt.Sprintf("Caution: entry %d -> %s (out of scope), the scan did not enter the site, it only saw a redirect stub.\n"+
				"  this is not \"the site is fine\", the scanner could not get in -- not a single page inside the site was ever scanned.\n"+
				"  if %s is within the authorised scope, add --scope \"%s\" and scan again; if it is single sign-on, a valid session is needed too, --cookie.\n"+
				"  (entry: %s)", e.Status, e.Redirect, e.Redirect, e.Redirect, truncate(e.URL, 120))
		}
	}
	for _, e := range d.Entry {
		if (e.Status == 401 || e.Status == 403) && !e.Blocked {
			// A 401 / 403 is usually not a mistyped URL: either a session is required, or bot
			// protection / a WAF blocked it by source (the kind that is not recognised as a block
			// page). Advising only "check the URL" would point people in the wrong direction.
			return fmt.Sprintf("Caution: the entry returned HTTP %d (access denied), nothing to crawl, the scan only saw this one page.\n"+
				"  this is not \"the site is fine\". Usual causes: login required -- supply a valid session with --cookie / --header; or bot protection / a WAF blocked you by source or fingerprint --\n"+
				"  lower the rate --rate 2, switch to an allowed source IP; or the entry URL itself may simply be wrong.\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
		if e.Status >= 400 && !e.Blocked {
			return fmt.Sprintf("Caution: the entry returned HTTP %d, nothing to crawl, the scan only saw this one error page.\n"+
				"  this is not \"the site is fine\". Check that the entry URL is written correctly, or pick a page that opens normally as the starting point (--url-file can feed several).\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
	}
	for _, e := range d.Entry {
		if e.Status >= 300 && e.Status < 400 {
			return fmt.Sprintf("Caution: the entry returned a %d redirect, which was not followed, the scan only saw a redirect stub.\n"+
				"  this is not \"the site is fine\". Check that the entry URL is written correctly, or use the redirect target itself as the starting point.\n"+
				"  (entry: %s)", e.Status, truncate(e.URL, 120))
		}
	}
	return ""
}

// SortedKeys2 returns the keys of a string map sorted, so the report is reproducible.
func SortedKeys2(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
