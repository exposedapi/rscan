package crawler

import (
	"fmt"

	"github.com/r1s1226/rscan/internal/report"
)

// Adjustable fixed caps (advanced options).
//
// The coverage panel used to tell the user "each host's share is fixed", "cap 500", "15 per host, 300 in
// total", yet those few numbers could not be adjusted at all -- the knob the panel pointed him at did not
// exist. Here they are turned into five advanced options, and the command line and the web UI share one
// set of validation rules and one set of default values:
//
//	--deep-fetches        deep-mining (lazy chunks / source maps) global quota    0 = derived from the request budget automatically (0.2%, 30~300)
//	--deep-per-host       deep-mining per-host share                              0 = 30
//	--sitemap-entries     entries adopted from the target site robots/sitemap     0 = 500
//	--host-entries        entries adopted per wildcard-discovered host            0 = 15
//	--host-entries-total  total entries adopted across wildcard-discovered hosts  0 = 300 (still shrunk by the request budget)
//
// Iron rule: with all of them at 0 (default) everything is word for word the same as before this group of
// options was added -- the same requests, the same order, the same ledger. A raised value only sends more
// bounded requests in the direction the user explicitly asked for, and every one of them has a second
// ceiling of its own that follows the request budget / page count (see the various *Ceiling functions), so
// filling in a big number does not spend the whole budget.

// The default value of each option. Exported, so the command line and the web UI take the defaults they
// display from here and no longer each write their own copy of the numbers.
const (
	// DefaultDeepPerHost is the default deep-mining per-host share, exactly the old deepHostShare.
	DefaultDeepPerHost = deepHostShare
	// DefaultSitemapEntries is the default number of entries adopted from the target site robots/sitemap.
	DefaultSitemapEntries = maxWellKnownURLs
	// DefaultHostEntries is the default number of entries adopted per wildcard-discovered host.
	DefaultHostEntries = maxDiscoveredSeedsPerOrigin
	// DefaultHostEntriesTotal is the default total number of entries adopted across wildcard-discovered hosts.
	DefaultHostEntriesTotal = maxDiscoveredSeedsTotal
)

// The largest value each option accepts. Anything larger is pointless: each deep-mining slot is one real
// request plus one script body in memory, and each entry is one crawl URL queued on the first level. If
// this is still not enough, it means the site should be split up and scanned in parts rather than raised
// further.
const (
	MaxDeepFetchesOpt      = 5000  // deep-mining global quota: more than this is mostly endless hash-named chunks (the automatic derivation caps at 300)
	MaxDeepPerHostOpt      = 500   // deep-mining per-host share: five hundred chunks on one host is already a very large single-page app
	MaxSitemapEntriesOpt   = 50000 // target site entries: matches the sitemap protocol's cap of 50,000 per single file
	MaxHostEntriesOpt      = 200   // entries per discovered host: they share the same allowance as the host's own page quota
	MaxHostEntriesTotalOpt = 5000  // total entries across discovered hosts: at most 100 hosts (maxDiscoveredOrigins) x 50 each
)

// Ceiling divisors for raised values. The number filled in is only "how much is wanted"; the value that
// actually takes effect is still held down by the request budget / page count, so that --deep-fetches 5000
// together with --max-requests 300 does not spend the whole budget on downloading scripts.
const (
	// deepUserMaxPermille: a raised deep-mining global quota takes at most one hundred per thousand (a
	// tenth) of the request budget.
	// The automatic derivation takes only two per thousand; when the user explicitly asks for more it is
	// relaxed to a tenth -- each slot is one request with a known cap, URLs are deduplicated, and a
	// fetched file is released as soon as it has been mined, so a tenth is a reasonable upper bound on
	// "willing to trade budget for chunks".
	// It is never below the automatically derived value, so filling in a big number can never yield less
	// than not filling it in at all.
	deepUserMaxPermille = 100

	// sitemapEntriesPagesDiv: the target site's robots/sitemap entries are all queued on the first level,
	// ahead of any page crawled by following links, and take at most half of "Max pages" -- the other half
	// is left for linked pages (the same practice as the discovered-host entries' "at most half of the
	// per-host page count").
	sitemapEntriesPagesDiv = 2
	// sitemapEntriesBudgetDiv: at the same time they take at most a twentieth of the request budget (each
	// entry page goes on to spend a number of probe requests of its own).
	sitemapEntriesBudgetDiv = 20

	// hostEntriesTotalRaisedDiv: a raised total of entries across discovered hosts takes at most a
	// fiftieth of the request budget (default budget sixty thousand -> 1200). The old rule was a
	// two-hundredth (discoveredSeedsTotalFor), which only had to cover the default 300; if a raised value
	// were still held down by that two-hundredth, this option would be useless under the default budget.
	hostEntriesTotalRaisedDiv = 50

	// wellKnownPoolFactor: the candidate pool is at least this many times the adoption cap, otherwise
	// there is no room to choose from (see the comment on maxWellKnownPool).
	wellKnownPoolFactor = 8
	// wellKnownPoolCeiling: the cap on the candidate pool. At most 3000 URLs are read from a single
	// sitemap, at most 12 files, plus robots.txt's 300 paths, so candidates never exceed about 36,000
	// anyway; 40,000 is taken, and a larger pool would only waste memory.
	wellKnownPoolCeiling = 40000
)

// CapOptions is the five adjustable caps; all 0 means the defaults are used.
type CapOptions struct {
	DeepFetches      int // deep-mining global quota; 0 = derived from the request budget automatically
	DeepPerHost      int // deep-mining per-host share; 0 = DefaultDeepPerHost
	SitemapEntries   int // entries adopted from the target site robots/sitemap; 0 = DefaultSitemapEntries
	HostEntries      int // entries adopted per wildcard-discovered host; 0 = DefaultHostEntries
	HostEntriesTotal int // total entries adopted across wildcard-discovered hosts; 0 = DefaultHostEntriesTotal
}

// Normalized turns an item whose value "is exactly the default" back into 0 (default). The web UI's form
// always sends the value of every box, and a box nobody changed sends the default number (30 / 500 / 15 /
// 300) -- they must be treated exactly like a box left empty: no "advanced cap" note is triggered and the
// code path taken is completely the same as for the default, so the default scan is word for word the same.
// The deep-mining global quota has no fixed default number (it is derived from the request budget), so for
// it only 0 counts as the default.
func (o CapOptions) Normalized() CapOptions {
	if o.DeepPerHost == DefaultDeepPerHost {
		o.DeepPerHost = 0
	}
	if o.SitemapEntries == DefaultSitemapEntries {
		o.SitemapEntries = 0
	}
	if o.HostEntries == DefaultHostEntries {
		o.HostEntries = 0
	}
	if o.HostEntriesTotal == DefaultHostEntriesTotal {
		o.HostEntriesTotal = 0
	}
	return o
}

// IsZero reports whether all five options are at their default (0, or exactly equal to the default value),
// i.e. this scan changed no cap at all.
func (o CapOptions) IsZero() bool { return o.Normalized() == CapOptions{} }

// Validate checks the value ranges: a negative number and a value over the maximum both error, and the
// error names which item it is and how large it may be. The command line and the web UI share it, so the
// wording gives the interface name and the command-line name at the same time.
func (o CapOptions) Validate() error {
	for _, c := range []struct {
		val  int
		max  int
		name string
		note string
	}{
		{o.DeepFetches, MaxDeepFetchesOpt, "deep-mining quota · global (deepFetches / --deep-fetches)", "0 derives it from the request budget automatically"},
		{o.DeepPerHost, MaxDeepPerHostOpt, "deep-mining quota · per host (deepPerHost / --deep-per-host)", fmt.Sprintf("0 means the default %d", DefaultDeepPerHost)},
		{o.SitemapEntries, MaxSitemapEntriesOpt, "site entries (sitemapEntries / --sitemap-entries)", fmt.Sprintf("0 means the default %d", DefaultSitemapEntries)},
		{o.HostEntries, MaxHostEntriesOpt, "host entries · per host (hostEntries / --host-entries)", fmt.Sprintf("0 means the default %d", DefaultHostEntries)},
		{o.HostEntriesTotal, MaxHostEntriesTotalOpt, "host entries · total (hostEntriesTotal / --host-entries-total)", fmt.Sprintf("0 means the default %d", DefaultHostEntriesTotal)},
	} {
		if c.val < 0 {
			return fmt.Errorf("%s value %d is invalid: cannot be negative (%s)", c.name, c.val, c.note)
		}
		if c.val > c.max {
			return fmt.Errorf("%s value %d is too large: max %d (%s). each slot is one real request plus memory, please split a huge site into several scans", c.name, c.val, c.max, c.note)
		}
	}
	return nil
}

// capState is the values that actually take effect inside the crawler. The zero value = everything at the
// default, so a crawler that does not go through SetCaps behaves unchanged.
type capState struct {
	deepFetches    int // the deep-mining global quota in effect; 0 = derived automatically
	deepPerHost    int // the deep-mining per-host share in effect; 0 = default
	sitemapEntries int // the target site entries in effect; 0 = default
	hostEntries    int // entries per discovered host (when used, still held down by half of the per-host page count); 0 = default
	hostTotal      int // total entries across discovered hosts (when used, still held down by the request budget); 0 = default
}

// deepFetchesCeiling is the largest effective value of a raised deep-mining global quota: the smaller of
// the option's cap and a tenth of the request budget, but never below the automatically derived value.
// maxRequests <= 0 means there is no budget limit.
func deepFetchesCeiling(maxRequests int) int {
	ceil := MaxDeepFetchesOpt
	if maxRequests > 0 {
		if b := maxRequests * deepUserMaxPermille / 1000; b < ceil {
			ceil = b
		}
	}
	if auto := deepBudgetFor(maxRequests); ceil < auto {
		ceil = auto
	}
	return ceil
}

// effectiveDeepFetches computes the deep-mining global quota that takes effect: 0 -> derived automatically
// (word for word the same as before); otherwise the user's value, but never above deepFetchesCeiling. A
// lowered value (below the automatic one) is honoured.
func effectiveDeepFetches(opt, maxRequests int) int {
	if opt <= 0 {
		return deepBudgetFor(maxRequests)
	}
	if ceil := deepFetchesCeiling(maxRequests); opt > ceil {
		return ceil
	}
	return opt
}

// sitemapEntriesCeiling is the largest effective value of a raised target site entries count, and the item
// that holds it down ("max_pages" / "max_requests" / an empty string means it is only the option's own max
// value). Never below the default 500.
func sitemapEntriesCeiling(maxPages, maxRequests int) (ceil int, by string) {
	ceil = MaxSitemapEntriesOpt
	if maxPages > 0 && maxPages/sitemapEntriesPagesDiv < ceil {
		ceil, by = maxPages/sitemapEntriesPagesDiv, "max_pages"
	}
	if maxRequests > 0 && maxRequests/sitemapEntriesBudgetDiv < ceil {
		ceil, by = maxRequests/sitemapEntriesBudgetDiv, "max_requests"
	}
	if ceil < DefaultSitemapEntries {
		ceil = DefaultSitemapEntries
	}
	return ceil, by
}

// effectiveSitemapEntries computes the target site entries count that takes effect: 0 -> 500 (word for word
// the same as before); a raised value is held down by the ceiling.
func effectiveSitemapEntries(opt, maxPages, maxRequests int) int {
	if opt <= 0 {
		return DefaultSitemapEntries
	}
	if ceil, _ := sitemapEntriesCeiling(maxPages, maxRequests); opt > ceil {
		return ceil
	}
	return opt
}

// hostEntriesTotalFor computes the total entries across discovered hosts that takes effect.
//
// Default (0) or exactly equal to the default 300: the original discoveredSeedsTotalFor is taken, word for
// word. Every other value is bounded by "the default value under the current budget":
//   - not above it: honoured (a lowered value), the same as before;
//   - above it: counts as raised, never above a fiftieth of the request budget (default budget sixty
//     thousand -> 1200), and never below the default value.
//
// Why the boundary is "the default value under the current budget" and not a fixed 300: when the request
// budget is below sixty thousand the default value is budget/200, which is less than 300. The total the
// panel suggests often falls between (the default value, 300), and if it were still handled as "take the
// smaller one when it is below 300", filling in what was suggested would be pushed back to the default
// value, which amounts to no adjustment at all.
func hostEntriesTotalFor(maxRequests, opt int) int {
	def := discoveredSeedsTotalFor(maxRequests)
	if opt <= 0 || opt == maxDiscoveredSeedsTotal {
		return def
	}
	if opt <= def {
		return opt
	}
	if maxRequests <= 0 {
		return opt
	}
	return min(opt, max(def, maxRequests/hostEntriesTotalRaisedDiv))
}

// SetCaps sets the five adjustable caps and must be called before Run (they are not changed again while it
// runs).
// It returns the notes shown to the user: which values were held down by the budget / page count. With
// everything at the default it returns nil and changes nothing.
// A value out of range (it should already have been stopped by Validate) is clamped into the legal interval
// here, so no number larger than the maximum is ever let out.
func (c *Crawler) SetCaps(o CapOptions) []string {
	clamp := func(v, max int) int {
		if v < 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	o.DeepFetches = clamp(o.DeepFetches, MaxDeepFetchesOpt)
	o.DeepPerHost = clamp(o.DeepPerHost, MaxDeepPerHostOpt)
	o.SitemapEntries = clamp(o.SitemapEntries, MaxSitemapEntriesOpt)
	o.HostEntries = clamp(o.HostEntries, MaxHostEntriesOpt)
	o.HostEntriesTotal = clamp(o.HostEntriesTotal, MaxHostEntriesTotalOpt)
	o = o.Normalized()
	if o.IsZero() {
		return nil
	}

	var notes []string
	maxReq, maxPages := c.cfg.MaxRequests, c.cfg.MaxPages

	c.mu.Lock()
	defer c.mu.Unlock()
	if o.DeepFetches > 0 {
		v := effectiveDeepFetches(o.DeepFetches, maxReq)
		c.caps.deepFetches = v
		c.deepBudget = v
		if v < o.DeepFetches {
			notes = append(notes, fmt.Sprintf("deep-mining global quota %d exceeds the ceiling, using %d (a tenth of request budget %d, never below the automatic value %d)",
				o.DeepFetches, v, maxReq, deepBudgetFor(maxReq)))
		}
	}
	if o.DeepPerHost > 0 {
		c.caps.deepPerHost = o.DeepPerHost
	}
	if o.SitemapEntries > 0 {
		v := effectiveSitemapEntries(o.SitemapEntries, maxPages, maxReq)
		c.caps.sitemapEntries = v
		if v < o.SitemapEntries {
			ceil, by := sitemapEntriesCeiling(maxPages, maxReq)
			notes = append(notes, fmt.Sprintf("site entries %d exceeds the ceiling, using %d (limited by %s; raise that first for more)",
				o.SitemapEntries, ceil, capBoundName(by)))
		}
	}
	if o.HostEntries > 0 {
		c.caps.hostEntries = o.HostEntries
	}
	if o.HostEntriesTotal > 0 {
		c.caps.hostTotal = o.HostEntriesTotal
		if v := hostEntriesTotalFor(maxReq, o.HostEntriesTotal); v < o.HostEntriesTotal {
			notes = append(notes, fmt.Sprintf("total entries across discovered hosts %d exceeds the ceiling, using %d (limited by request budget %d)",
				o.HostEntriesTotal, v, maxReq))
		}
	}
	return notes
}

// capBoundName turns the item that holds the ceiling down into a name the user can understand.
func capBoundName(by string) string {
	switch by {
	case "max_pages":
		return "half of Max pages (--max-pages)"
	case "max_requests":
		return "a twentieth of the request budget (--max-requests)"
	}
	return "the option's own max value"
}

// ---- reading the values in effect (for the gates all over the place; zero value = default) ----

// effDeepLimit is the deep-mining global quota in effect.
func (c *Crawler) effDeepLimit() int {
	if c.caps.deepFetches > 0 {
		return c.caps.deepFetches
	}
	return deepBudgetFor(c.cfg.MaxRequests)
}

// effDeepPerHost is the deep-mining per-host share in effect.
func (c *Crawler) effDeepPerHost() int {
	if c.caps.deepPerHost > 0 {
		return c.caps.deepPerHost
	}
	return deepHostShare
}

// effSitemapEntries is the number of entries adopted from the target site robots/sitemap that is in effect.
func (c *Crawler) effSitemapEntries() int {
	if c.caps.sitemapEntries > 0 {
		return c.caps.sitemapEntries
	}
	return maxWellKnownURLs
}

// effWellKnownPool is the capacity of the target site candidate pool: 4000 by default (the same as before);
// it grows along with a raised adoption cap, otherwise the pool would be smaller than the cap and the cap
// would be useless.
func (c *Crawler) effWellKnownPool() int {
	n := c.effSitemapEntries() * wellKnownPoolFactor
	if n > wellKnownPoolCeiling {
		n = wellKnownPoolCeiling
	}
	if n < maxWellKnownPool {
		n = maxWellKnownPool
	}
	return n
}

// effHostEntries is the number of entries adopted per discovered host that is in effect (not counting the
// hold-down by half of the per-host page count).
func (c *Crawler) effHostEntries() int {
	if c.caps.hostEntries > 0 {
		return c.caps.hostEntries
	}
	return maxDiscoveredSeedsPerOrigin
}

// effHostTotal is the total number of entries adopted across discovered hosts that is in effect (the
// hold-down by the request budget is already counted).
func (c *Crawler) effHostTotal() int {
	return hostEntriesTotalFor(c.cfg.MaxRequests, c.caps.hostTotal)
}

// ---- suggestions when a cap is reached ----

// CapAdvice returns "which adjustable cap got stuck and what it is suggested to be raised to". It returns
// nil when no adjustable cap was reached at all.
// It is all arithmetic on counts that already exist: it sends no request and changes no crawl result.
func (c *Crawler) CapAdvice() *report.CapAdvice {
	c.mu.Lock()
	defer c.mu.Unlock()
	var adv report.CapAdvice
	found := false

	if a := &c.deepAcct; len(a.over) > 0 {
		found = true
		d := &report.DeepAdvice{
			Limit:      c.effDeepLimit(),
			HostShare:  c.effDeepPerHost(),
			OverGlobal: a.overGlobal,
			OverHost:   a.overHost,
			OverBytes:  a.overBytes,
			BytesCapMB: maxDeepBytes >> 20,
		}
		// Once the global quota is relaxed, the ones held back by the per-host share will come asking for
		// slots too, so the computation goes by "everything that wants to be fetched".
		// It is not computed only when the global quota has already held someone back: when the global
		// quota is exactly used up and only the per-host share held someone back, raising the per-host
		// share on its own eats into the global slots and the hosts further down the queue get squeezed
		// out instead (what was fetched by default is no longer fetched).
		// So as soon as "already allowed + those that never got its turn" exceeds the global quota, the
		// suggestion for the global quota is given along with it.
		if a.overGlobal > 0 || (a.overHost > 0 && a.used+a.overUnion > d.Limit) {
			d.NeedGlobal = min(a.used+a.overUnion, MaxDeepFetchesOpt)
			d.MaxEffectiveGlobal = deepFetchesCeiling(c.cfg.MaxRequests)
		}
		if a.overHost > 0 {
			d.NeedHost = min(c.effDeepPerHost()+a.maxOverByHost(), MaxDeepPerHostOpt)
		}
		adv.Deep = d
	}

	if c.wk.Candidates > c.wk.Adopted || c.wk.PoolDropped > 0 {
		found = true
		ceil, by := sitemapEntriesCeiling(c.cfg.MaxPages, c.cfg.MaxRequests)
		adv.Sitemap = &report.SitemapAdvice{
			Cap:          c.effSitemapEntries(),
			Need:         min(c.wk.Candidates+c.wk.PoolDropped, MaxSitemapEntriesOpt),
			MaxEffective: ceil,
			BoundBy:      by,
		}
	}

	if c.wk.HostQuotaDropped > 0 || c.wk.HostTotalDropped > 0 {
		found = true
		h := &report.HostEntriesAdvice{
			PerHost:        c.wk.HostQuota,
			Total:          c.wk.HostTotalCap,
			PerHostDropped: c.wk.HostQuotaDropped,
			TotalDropped:   c.wk.HostTotalDropped,
		}
		if c.wk.HostQuotaDropped > 0 {
			h.NeedPerHost = min(c.wk.HostQuotaNeed, MaxHostEntriesOpt)
			if pph := c.MaxPagesPerHost; pph > 0 {
				// per-host entries take at most half of the per-host page count: if more than that is
				// wanted, raising --host-entries alone will not make all of it take effect.
				h.MaxEffectivePerHost = pph / 2
				if pph/2 <= c.wk.HostQuota {
					h.PerHostBoundByPages = true // already held at half of the page count: raising --host-entries is of no use at all
				}
			}
		}
		// The total need is recomputed "after each host is raised to the suggested value" (HostNeedTotal
		// in wellknown.go). As soon as the per-host cap is raised, the total worked out from the current
		// cap alone is no longer enough; even when no host was ever held back by the total cap, a warning
		// is still needed when raising the per-host value would make the total reach its cap.
		if need := min(c.wk.HostNeedTotal, MaxHostEntriesTotalOpt); need > c.wk.HostTotalCap {
			if need == DefaultHostEntriesTotal {
				// Filling in 300 is taken as "default" (a box the web UI never changed sends 300), and
				// with a budget below sixty thousand it is still budget/200: when the suggested value is
				// exactly 300, one more is given so that following it really does take effect (300 are
				// needed, and handing out 301 slots does no harm).
				need++
			}
			h.NeedTotal = need
			if c.cfg.MaxRequests > 0 {
				h.MaxEffectiveTotal = min(MaxHostEntriesTotalOpt, c.cfg.MaxRequests/hostEntriesTotalRaisedDiv)
			}
		}
		adv.HostEntries = h
	}

	if !found {
		return nil
	}
	return &adv
}

// hostKeepOrder computes the slots for "below that many candidates, document order is kept": the per-host
// slots in the default case (DefaultHostEntries, then held down by half of the per-host page count), and
// never above the quota actually in effect.
// When --host-entries has not been raised it is exactly equal to the quota and the selection logic is word
// for word the same as before; once raised it still stays at the default slots, see the comment on
// pickRoundRobinKeep.
func hostKeepOrder(quota, maxPagesPerHost int) int {
	base := DefaultHostEntries
	if maxPagesPerHost > 0 && maxPagesPerHost/2 < base {
		base = maxPagesPerHost / 2
	}
	return min(base, quota)
}
