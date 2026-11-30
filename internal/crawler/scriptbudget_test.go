package crawler

import (
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

func budgetCrawler(t *testing.T, maxReq int) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.MaxRequests = maxReq
	return &Crawler{cfg: cfg}
}

// The gate must follow the budget; that is where this whole thing starts.
//
// The old cap was a hard-coded eight, with the reason written down as "stop script downloads
// from burning the budget away" -- a gate that was supposed to protect the budget, yet never
// looked at how big the budget was itself.
// Exactly the same fault the archive endpoint quota had back then.
func TestScriptBudgetFollowsRequestBudget(t *testing.T) {
	cases := []struct {
		budget int
		want   int
	}{
		{0, maxDistinctScripts},       // unlimited budget
		{-1, maxDistinctScripts},      // same as above
		{100, minDistinctScripts},     // a small budget still gets the floor
		{20000, 600},                  // the old default budget
		{60000, 1800},                 // the current default budget
		{1000000, maxDistinctScripts}, // a huge budget hits the upper bound
	}
	// The upper-bound case is computed from the constant, not written out as a number.
	//
	// This used to read {100000, 2000} -- 2000 was the maxDistinctScripts of the time.
	// Once the upper bound was raised to 5000 this case went red, while the code was in fact
	// right: a budget of one hundred thousand works out to 3000, which neither hits the upper
	// bound nor miscounts. Mixing a number that moves along with the code, such as "the upper
	// bound of the time", into an assertion plants a false alarm for every future change of a
	// parameter.
	// Take a budget that clearly exceeds the upper bound, and do not step on the rounding edge of
	// integer division.
	cases = append(cases, struct {
		budget int
		want   int
	}{maxDistinctScripts * 1000 / scriptSharePermille * 2, maxDistinctScripts})

	for _, c := range cases {
		if got := distinctScriptBudget(c.budget); got != c.want {
			t.Errorf("budget %d: quota %d, want %d", c.budget, got, c.want)
		}
	}
}

// The quota under the default budget must be markedly higher than the script count of a real
// site, otherwise nothing has really been loosened.
//
// Same-origin scripts measured on the home pages of eight sites: twenty-five at most, on a
// research site, fifty-three in all.
func TestDefaultBudgetCoversRealSites(t *testing.T) {
	const measuredBiggestSite = 25
	const measuredEightSitesTotal = 53
	got := distinctScriptBudget(config.Default().MaxRequests)
	if got < measuredEightSitesTotal*4 {
		t.Errorf("the default quota %d is too tight: the same-origin scripts measured on the home pages of eight sites come to %d on their own, "+
			"%d on the largest single site, the quota should leave an order of magnitude of room",
			got, measuredEightSitesTotal, measuredBiggestSite)
	}
}

// The per-page gate must have room for the largest page in the measurements, otherwise an SPA
// still cannot be read in full.
//
// A single-page application may have just one index.html for the whole site loading thirty or
// forty chunks; there are not enough pages, so the fallback of "topping up slowly across pages"
// simply does not exist.
func TestPerPageCapCoversBiggestMeasuredPage(t *testing.T) {
	const measuredBiggestPage = 25
	if maxNewScriptsPerPage <= measuredBiggestPage {
		t.Errorf("the per-page cap %d has no room for the %d same-origin scripts of the largest measured page",
			maxNewScriptsPerPage, measuredBiggestPage)
	}
}

// Slots are deducted per script, and once they are used up nothing more is let through.
func TestScriptSlotStopsAtLimit(t *testing.T) {
	c := budgetCrawler(t, 100) // quota = minDistinctScripts
	limit := minDistinctScripts

	for i := 0; i < limit; i++ {
		if !c.takeScriptSlot(srcName(i)) {
			t.Fatalf("number %d was already refused, the quota is %d", i+1, limit)
		}
	}
	if c.takeScriptSlot(srcName(limit)) {
		t.Error("still letting through past the quota")
	}
	fetched, overQuota, unread, got := c.ScriptBudget()
	if fetched != limit || got != limit {
		t.Errorf("usage %d/%d, want %d/%d", fetched, got, limit, limit)
	}
	if overQuota != 1 {
		t.Errorf("scripts over quota %d, want 1", overQuota)
	}
	if unread != 0 {
		t.Errorf("over quota should not be recorded as 'cannot be fetched', got %d", unread)
	}
}

// When one script is referenced by several pages and hits the quota, it may count as only one
// held back.
//
// An inflated number is as good as no number: reporting "400 held back" makes people think the
// site is absurdly large, when in fact it may be just the same bundle referenced by four hundred
// pages.
func TestDroppedScriptsCountDistinctURLs(t *testing.T) {
	c := budgetCrawler(t, 100)
	for i := 0; i < minDistinctScripts; i++ {
		c.takeScriptSlot(srcName(i))
	}
	for i := 0; i < 50; i++ {
		c.takeScriptSlot("https://ex.com/same-bundle.js")
	}
	if _, overQuota, _, _ := c.ScriptBudget(); overQuota != 1 {
		t.Errorf("the same script held back 50 times should count as 1, got %d", overQuota)
	}
}

// The quota must be reportable even when no script has been fetched; it must not come back zero.
func TestScriptBudgetReportsLimitBeforeAnyFetch(t *testing.T) {
	c := budgetCrawler(t, 20000)
	fetched, overQuota, unread, limit := c.ScriptBudget()
	if fetched != 0 || overQuota != 0 || unread != 0 {
		t.Errorf("there is usage before anything was fetched: %d/%d/%d", fetched, overQuota, unread)
	}
	if limit != distinctScriptBudget(20000) {
		t.Errorf("the quota is reported as %d, want %d", limit, distinctScriptBudget(20000))
	}
}

// The quota should only loosen, never tighten: under any budget the new quota must not fall below
// the old hard-coded eight.
//
// This is the floor that guards against a regression. The change was made because "eight is too
// small", so if some future change of a parameter ever took one of the cases below eight, that
// would be building the very problem it set out to solve all over again.
func TestNewBudgetNeverTighterThanOldHardcodedCap(t *testing.T) {
	const oldHardcoded = 8
	for _, b := range []int{-1, 0, 1, 10, 100, 500, 2000, 20000, 100000} {
		if got := distinctScriptBudget(b); got < oldHardcoded {
			t.Errorf("under budget %d the quota is %d, below the old hard-coded %d -- that is a regression", b, got, oldHardcoded)
		}
	}
}

func srcName(i int) string {
	return "https://ex.com/s" + itoaSmall(i) + ".js"
}

func itoaSmall(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// A failed fetch must not be cached as "mined it, the result was empty".
//
// A failure used to write the cache all the same, and the next page, finding "there is a record
// and its content is empty", would skip it outright -- one timeout left the whole scan
// permanently blind to that bundle, and without any hint at all.
// Scripts are the main hiding place of endpoints, so losing one loses a whole field of view, not
// one URL.
func TestFailedScriptIsRetriedNotCachedAsEmpty(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	const src = "https://ex.com/app.js"

	c.takeScriptSlot(src)
	c.noteScriptFailure(src)

	if _, cached := c.scriptMined[src]; cached {
		t.Fatal("the very first failure was written into the cache, this script will never be retried again")
	}
	if _, _, unread, _ := c.ScriptBudget(); unread != 0 {
		t.Errorf("a script that can still be tried should not count under 'was not read', got %d", unread)
	}
}

// But it cannot be retried without end either: when a script that never opens is referenced by
// dozens of pages, trying it once per page is dozens of wasted requests.
func TestFailedScriptStopsAfterRetryCap(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	const src = "https://ex.com/dead.js"

	for i := 0; i < scriptRetryCap; i++ {
		c.takeScriptSlot(src)
		c.noteScriptFailure(src)
	}
	if _, cached := c.scriptMined[src]; !cached {
		t.Errorf("still retrying after %d full attempts, which will burn the budget away", scriptRetryCap)
	}
	if _, quota, unread, _ := c.ScriptBudget(); unread != 1 || quota != 0 {
		t.Errorf("what cannot be fetched must be recorded under unread, not the quota: quota %d, was not read %d", quota, unread)
	}
}

// A slot stands for "read a script". What was not read should be refunded, otherwise a batch of
// transient failures alone can burn the quota away, leaving the scripts that really can be read
// with no slot.
func TestFailedFetchRefundsItsSlot(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}

	c.takeScriptSlot("https://ex.com/a.js")
	c.takeScriptSlot("https://ex.com/b.js")
	if used, _, _, _ := c.ScriptBudget(); used != 2 {
		t.Fatalf("usage is %d after claiming two slots", used)
	}
	c.noteScriptFailure("https://ex.com/b.js")
	if used, _, _, _ := c.ScriptBudget(); used != 1 {
		t.Errorf("the failure did not refund the slot, usage is still %d", used)
	}
}

// A refund must not take usage negative.
func TestRefundNeverGoesNegative(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	for i := 0; i < 5; i++ {
		c.noteScriptFailure("https://ex.com/x.js")
	}
	if used, _, _, _ := c.ScriptBudget(); used < 0 {
		t.Errorf("usage was refunded into the negative: %d", used)
	}
}

// Once a failure has refunded its slot, a script that never got its turn earlier may get its turn
// later.
// It must not count under both "was not read" and "read" at once, or the reported number is
// inflated.
func TestScriptLeavesOverQuotaListOnceFetched(t *testing.T) {
	c := budgetCrawler(t, 100)
	c.scriptMined = map[string][]string{}
	limit := minDistinctScripts

	for i := 0; i < limit; i++ {
		c.takeScriptSlot(srcName(i))
	}
	const late = "https://ex.com/late.js"
	if c.takeScriptSlot(late) {
		t.Fatal("the quota is full yet it was let through")
	}
	if _, quota, _, _ := c.ScriptBudget(); quota != 1 {
		t.Fatalf("over quota should count as 1, got %d", quota)
	}

	// one script failed to fetch and refunded its slot, so the one just now got its turn
	c.noteScriptFailure(srcName(0))
	if !c.takeScriptSlot(late) {
		t.Fatal("still not let through after the slot was refunded")
	}
	if _, quota, _, _ := c.ScriptBudget(); quota != 0 {
		t.Errorf("a script that has already been read is still on the 'over quota' list, an inflated number: %d", quota)
	}
}
