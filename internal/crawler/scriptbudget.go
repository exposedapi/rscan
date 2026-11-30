package crawler

// Quota for script mining.
//
// There used to be a single gate: at most eight external scripts per page. What it held back
// was not waste, it was coverage.
//
// Same-origin script counts measured on the home pages of eight real sites: twenty-five on a
// research site, seventeen on a retail site, all the rest within eight. That is to say,
// seventeen scripts on that research site's home page -- close to seventy percent of the whole
// site's JS -- sit behind this gate, and what is saved is seventeen requests. The same-origin
// scripts of the eight sites add up to fifty-three in all, and reading every one of them costs
// less than three per mille of the default budget.
//
// This trade-off is backwards, for three reasons:
//
// First, a script is the thing with the highest return per request. Out of one bundle you can
// mine dozens of endpoints and hundreds of parameter names, plus the two downward paths of
// source maps and lazy chunks. Fetching one ordinary page usually buys only a few links.
//
// Second, external scripts are cached globally by URL, and a cache hit consumes no quota. So
// the cap on the real cost is "the number of distinct scripts across the site", not "page count
// times scripts per page". The former is dozens, the latter is thousands, and setting the cap
// by the latter amounts to tightening for a worst case that simply never happens.
//
// Third, the deadliest case is the single-page application: the whole site may have just one
// index.html loading thirty or forty chunks. There are not enough pages, so the chance to top
// up across pages does not exist and the ninth script onwards is never read. And chunks are
// exactly where the route table and the API calls hide.
//
// So it was changed to work the same way as the archive endpoint quota: the gate has to look at
// how big the budget is.
const (
	// scriptSharePercent is the share of the request budget that script fetching may take,
	// written in per mille.
	//
	// Thirty per mille, that is three percent. The default budget of twenty thousand works out
	// to six hundred distinct scripts -- an order of magnitude above the largest site in the
	// measurements, which amounts to no limit at all on a normal site while still keeping a
	// floor that stops an abnormal site from running away.
	scriptSharePermille = 30

	// minDistinctScripts is the floor that is guaranteed without looking at the budget.
	//
	// Scripts should not be choked off even when the budget is very small: rather than fetch
	// twenty pages and look at three scripts on each, it is better to fetch five pages and read
	// their scripts through, because the latter mines far more endpoints.
	minDistinctScripts = 60

	// maxDistinctScripts is the absolute cap.
	//
	// Two thousand distinct scripts is no longer the order of magnitude of "one site", it most
	// likely means endless chunks with hashed file names have been crawled into, and it is time
	// to stop.
	// The upper bound was raised from 2000 to 5000, loosened along with the request budget.
	// A budget of sixty thousand works out to 1800, already very close to two thousand, and
	// without raising it the next change to the budget would run straight into it.
	maxDistinctScripts = 5000

	// maxNewScriptsPerPage is how many scripts a single page may newly fetch at most.
	//
	// The job of this gate has changed: it is no longer total-volume control (that is left to
	// the global quota), it is there to stop any one page from eating the global quota in one go
	// and leaving the pages after it unable to fetch a single script.
	// Thirty-two is enough to cover the largest page in the measurements (twenty-five), with
	// room to spare.
	//
	// Note that it counts only the newly fetched ones: a script that hits the cache takes no
	// slot, so when the same bundle is referenced by dozens of pages together this number is not
	// consumed over and over.
	maxNewScriptsPerPage = 32
)

// distinctScriptBudget works out from the request budget how many distinct scripts may be
// fetched across the site at most.
//
// budget <= 0 means there is no budget limit, and the upper bound is used then.
func distinctScriptBudget(budget int) int {
	if budget <= 0 {
		return maxDistinctScripts
	}
	n := budget * scriptSharePermille / 1000
	if n < minDistinctScripts {
		return minDistinctScripts
	}
	if n > maxDistinctScripts {
		return maxDistinctScripts
	}
	return n
}

// takeScriptSlot claims one global script slot.
//
// Call it only when a request really is about to be sent -- a script that hits the cache should
// not consume a slot, otherwise when the same bundle is referenced by dozens of pages the slot
// is deducted over and over and the gate falls back to being "a quota per page".
//
// The caller must already hold c.mu.
func (c *Crawler) takeScriptSlot(src string) bool {
	if c.scriptLimit <= 0 {
		c.scriptLimit = distinctScriptBudget(c.cfg.MaxRequests)
	}
	if c.scriptFetched >= c.scriptLimit {
		// Book-keeping deduplicated by URL. When the same script is referenced by dozens of
		// pages, what was held back is one script, not dozens -- an inflated number is as good
		// as no number.
		if c.scriptOverQuota == nil {
			c.scriptOverQuota = map[string]bool{}
		}
		c.scriptOverQuota[src] = true
		return false
	}
	// Once a slot is obtained, strike the script off the "over quota" list.
	//
	// A failure refunds the slot, so a script that never got its turn earlier really can get its
	// turn later on. Without striking it off it would count under both "was not read" and "read"
	// at once, and the reported number would be inflated.
	delete(c.scriptOverQuota, src)
	c.scriptFetched++
	return true
}

// ScriptBudget returns the usage of script fetching, so that it can be reported truthfully when
// the scan ends.
//
// The number of scripts that were not read must be stated, and the reason must be told apart:
// over quota means "the budget should be raised", cannot be fetched means "that file is out of
// reach". Coverage being cut without the user knowing is worse than small coverage itself -- he
// will take this run's result for the whole picture of this asset.
func (c *Crawler) ScriptBudget() (fetched, overQuota, unread, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit = c.scriptLimit
	if limit <= 0 {
		limit = distinctScriptBudget(c.cfg.MaxRequests)
	}
	return c.scriptFetched, len(c.scriptOverQuota), len(c.scriptUnread), limit
}

// scriptRetryCap is how many more times the same script may be tried after a fetch failure.
//
// Two. The first failure is quite likely transient -- a rate limit, a connection reset by peer,
// page fetches landing on it concurrently; failures of that kind often succeed when tried again
// from another page. But it cannot be tried without end either: when a script that never opens
// is referenced by dozens of pages, trying it once per page is dozens of wasted requests. After
// two full attempts without success it is accepted, recorded in the "was not read" list and
// reported truthfully.
const scriptRetryCap = 2

// noteScriptFailure records one fetch failure and decides whether to try again.
//
// The slot must be refunded: a slot stands for "read a script", and what was not read should not
// hold one. Without the refund, a batch of transient failures alone can burn the quota away,
// leaving the scripts that really can be read with no slot.
//
// The caller must already hold c.mu.
func (c *Crawler) noteScriptFailure(src string) {
	if c.scriptFails == nil {
		c.scriptFails = map[string]int{}
	}
	c.scriptFails[src]++
	if c.scriptFetched > 0 {
		c.scriptFetched-- // refund the slot
	}
	if c.scriptFails[src] >= scriptRetryCap {
		// The tries are used up. Settle it as an empty result so later pages hit the cache and
		// skip it, and at the same time record it in the "was not read" list -- this number must
		// be reported, it cannot be swallowed.
		c.scriptMined[src] = nil
		if c.scriptUnread == nil {
			c.scriptUnread = map[string]bool{}
		}
		c.scriptUnread[src] = true
	}
}
