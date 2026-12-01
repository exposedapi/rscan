package crawler

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The five adjustable fixed caps (see capopts.go).
//
// The coverage panel used to tell the user "each host's share is fixed", "cap 500", yet those few numbers
// could not be adjusted.
// Four things are pinned here: not one of the default numbers changed; the default / the default values
// filled in / not calling SetCaps all behave word for word the same; a raised value really does take
// effect, and is held inside a bounded range by the request budget / page count; when a cap is reached it
// can say which option to adjust and what to adjust it to.

// The default values are exactly the numbers that used to be hard-coded. Changing any one of them changes
// the behaviour of "leave it empty".
func TestCapOptionDefaultsArePinned(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"deep-mining per-host share", DefaultDeepPerHost, 30},
		{"site entries", DefaultSitemapEntries, 500},
		{"entries per discovered host", DefaultHostEntries, 15},
		{"total entries across discovered hosts", DefaultHostEntriesTotal, 300},
		{"deep-mining global max value", MaxDeepFetchesOpt, 5000},
		{"deep-mining per-host max value", MaxDeepPerHostOpt, 500},
		{"site entries max value", MaxSitemapEntriesOpt, 50000},
		{"per-host entries max value", MaxHostEntriesOpt, 200},
		{"total entries max value", MaxHostEntriesTotalOpt, 5000},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
	// The default values must fall inside their own legal ranges, otherwise the web UI sending the default
	// numbers back would be refused.
	if err := (CapOptions{DeepPerHost: DefaultDeepPerHost, SitemapEntries: DefaultSitemapEntries,
		HostEntries: DefaultHostEntries, HostEntriesTotal: DefaultHostEntriesTotal}).Validate(); err != nil {
		t.Errorf("the default values do not pass validation themselves: %v", err)
	}
}

// Validation: a negative number and a value over the maximum both error, and the error names which item it
// is and what the maximum is; 0 and exactly equal to the maximum are legal.
func TestCapOptionsValidate(t *testing.T) {
	cases := []struct {
		name string
		o    CapOptions
		max  int
		flag string
	}{
		{"deep-mining global", CapOptions{DeepFetches: MaxDeepFetchesOpt + 1}, MaxDeepFetchesOpt, "--deep-fetches"},
		{"deep-mining per-host", CapOptions{DeepPerHost: MaxDeepPerHostOpt + 1}, MaxDeepPerHostOpt, "--deep-per-host"},
		{"site entries", CapOptions{SitemapEntries: MaxSitemapEntriesOpt + 1}, MaxSitemapEntriesOpt, "--sitemap-entries"},
		{"per-host entries", CapOptions{HostEntries: MaxHostEntriesOpt + 1}, MaxHostEntriesOpt, "--host-entries"},
		{"total entries", CapOptions{HostEntriesTotal: MaxHostEntriesTotalOpt + 1}, MaxHostEntriesTotalOpt, "--host-entries-total"},
	}
	for _, c := range cases {
		err := c.o.Validate()
		if err == nil {
			t.Errorf("%s: over the maximum %d should error", c.name, c.max)
			continue
		}
		if !strings.Contains(err.Error(), c.flag) || !strings.Contains(err.Error(), fmt.Sprint(c.max)) {
			t.Errorf("%s: the error must name the option %s and the max value %d, got %q", c.name, c.flag, c.max, err)
		}
	}
	if err := (CapOptions{DeepFetches: -1}).Validate(); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Errorf("a negative number should error and say it is negative: %v", err)
	}
	if err := (CapOptions{HostEntriesTotal: -300}).Validate(); err == nil {
		t.Error("a negative number should error")
	}
	// control: all 0 and exactly equal to the maximum are both legal.
	if err := (CapOptions{}).Validate(); err != nil {
		t.Errorf("all at the default should be legal: %v", err)
	}
	max := CapOptions{MaxDeepFetchesOpt, MaxDeepPerHostOpt, MaxSitemapEntriesOpt, MaxHostEntriesOpt, MaxHostEntriesTotalOpt}
	if err := max.Validate(); err != nil {
		t.Errorf("exactly equal to the maximum should be legal: %v", err)
	}
}

// A value that is exactly the default = nothing filled in: Normalized turns it back into 0, IsZero is true,
// SetCaps sets nothing and says nothing.
// The web UI sends the value of every box every time, and a box nobody changed sends the default number;
// they must not trigger any new behaviour.
func TestCapOptionsEqualToDefaultsAreTreatedAsUnset(t *testing.T) {
	defaults := CapOptions{DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300}
	if !defaults.IsZero() || defaults.Normalized() != (CapOptions{}) {
		t.Fatalf("filling in the default values should be the same as the default: %+v", defaults.Normalized())
	}
	// The deep-mining global quota has no fixed default number, only 0 is the default.
	if (CapOptions{DeepFetches: 120}).IsZero() {
		t.Error("the deep-mining global quota filled in as 120 is not the default (the default is automatic from the budget)")
	}
	for name, o := range map[string]CapOptions{"all 0": {}, "all default values": defaults} {
		c := newDeepUnitCrawler(t, 0)
		if notes := c.SetCaps(o); notes != nil {
			t.Errorf("%s: there should not be any note: %v", name, notes)
		}
		if c.caps != (capState{}) {
			t.Errorf("%s: the state in effect should be untouched (all zero), got %+v", name, c.caps)
		}
		if c.deepBudget != deepBudgetFor(c.cfg.MaxRequests) {
			t.Errorf("%s: the deep-mining global balance was changed: %d", name, c.deepBudget)
		}
	}
	// When only one item is changed the rest stay at the default: the other items are not set along with it.
	c := newDeepUnitCrawler(t, 0)
	c.SetCaps(CapOptions{DeepPerHost: 40, SitemapEntries: 500})
	if c.caps != (capState{deepPerHost: 40}) {
		t.Errorf("only the deep-mining per-host share should have been set: %+v", c.caps)
	}
}

// The various ceilings: a raised value is held down by the budget / page count, but never below the
// default / automatic value; a lowered value is honoured.
func TestCapCeilingsAreBounded(t *testing.T) {
	// deep-mining global: automatic = two per thousand (30~300); raised goes up to a tenth of the budget at
	// most, and is then held down by the option's max value 5000.
	for _, c := range []struct{ opt, budget, want int }{
		{0, 60000, 120},     // default: word for word the same as before
		{0, 1000, 30},       // small budget: still the lower bound 30
		{0, 0, 300},         // unlimited budget: still the cap of 300
		{400, 60000, 400},   // raised: a tenth of the budget = 6000, does not hold it down
		{5000, 60000, 5000}, // the option's max value
		{5000, 20000, 2000}, // held down by a tenth of the budget
		{5000, 1000, 100},   // small budget: a tenth = 100
		{5000, 100, 30},     // tiny budget: never below the automatic value 30
		{10, 60000, 10},     // a lowered value is honoured
		{5000, 0, 5000},     // unlimited budget: the option's max value
	} {
		if got := effectiveDeepFetches(c.opt, c.budget); got != c.want {
			t.Errorf("effectiveDeepFetches(%d, budget %d) = %d, want %d", c.opt, c.budget, got, c.want)
		}
	}
	// site entries: half of Max pages, a twentieth of the request budget, the smaller of the two, never
	// below the default 500.
	for _, c := range []struct {
		opt, pages, budget, want int
		by                       string
	}{
		{0, 5000, 60000, 500, ""},
		{800, 5000, 60000, 800, "max_pages"},         // the ceiling is half the page count, 2500, and 800 does not touch it
		{50000, 5000, 60000, 2500, "max_pages"},      // half the page count 2500 < budget 3000
		{50000, 100000, 60000, 3000, "max_requests"}, // a twentieth of the budget, 3000
		{50000, 1000, 600, 500, "max_requests"},      // both very small: never below the default 500
		{20, 5000, 60000, 20, "max_pages"},           // a lowered value is honoured
	} {
		if got := effectiveSitemapEntries(c.opt, c.pages, c.budget); got != c.want {
			t.Errorf("effectiveSitemapEntries(%d, pages %d, budget %d) = %d, want %d", c.opt, c.pages, c.budget, got, c.want)
		}
		if c.opt > 0 {
			if _, by := sitemapEntriesCeiling(c.pages, c.budget); by != c.by {
				t.Errorf("who holds the ceiling(pages %d, budget %d) down: %q, want %q", c.pages, c.budget, by, c.by)
			}
		}
	}
	// total across discovered hosts: the default / 300 filled in = the old rule (a two-hundredth of the
	// budget, capped at 300); raised goes up to a fiftieth of the budget at most.
	for _, c := range []struct{ opt, budget, want int }{
		{0, 60000, 300},
		{300, 60000, 300},
		{0, 10000, 50},   // small budget: the old rule shrinks it
		{300, 10000, 50}, // filling in the default value does the same
		{600, 60000, 600},
		{5000, 60000, 1200}, // a fiftieth of the budget
		{600, 10000, 200},   // raised under a small budget: a fiftieth of the budget, still above the old rule's 50
		{100, 60000, 100},   // a lowered value is honoured
		{100, 10000, 100},   // above the default 50 under the current budget counts as raised (within a fiftieth of the budget, 200); it used to be pushed back to 50, which made the panel's suggestion useless
		{40, 10000, 40},     // not above the current default is honoured (a lowered value)
		{270, 30000, 270},   // under a small budget (default 150) a suggested value below 300 must take effect too
		{5000, 0, 5000},     // unlimited budget
		{0, 0, 300},
	} {
		if got := hostEntriesTotalFor(c.budget, c.opt); got != c.want {
			t.Errorf("hostEntriesTotalFor(budget %d, %d) = %d, want %d", c.budget, c.opt, got, c.want)
		}
		// Iron rule: a raised value (>300, or above the default value under the current budget) is never
		// below the value when nothing is filled in.
		if c.opt > discoveredSeedsTotalFor(c.budget) && hostEntriesTotalFor(c.budget, c.opt) < hostEntriesTotalFor(c.budget, 0) {
			t.Errorf("budget %d: raised to %d yields less than the default instead", c.budget, c.opt)
		}
	}
	// candidate pool: 4000 by default, unchanged; it grows along when raised, capped at 40,000.
	for _, c := range []struct{ entries, want int }{{0, 4000}, {500, 4000}, {800, 6400}, {50000, 40000}} {
		cr := newDeepUnitCrawler(t, 0)
		cr.caps.sitemapEntries = c.entries
		if got := cr.effWellKnownPool(); got != c.want {
			t.Errorf("the candidate pool for adoption cap %d = %d, want %d", c.entries, got, c.want)
		}
	}
}

// A value over the ceiling is clamped, and that is said out loud (what it is using, what holds it down).
func TestSetCapsReportsWhatBinds(t *testing.T) {
	c := newDeepUnitCrawler(t, 20000)
	notes := c.SetCaps(CapOptions{DeepFetches: 5000, SitemapEntries: 50000, HostEntriesTotal: 5000})
	if c.caps.deepFetches != 2000 || c.deepBudget != 2000 {
		t.Errorf("deep-mining global 5000 should use 2000 under budget 20000: %+v balance %d", c.caps, c.deepBudget)
	}
	if c.caps.sitemapEntries != 1000 { // half of the page count 5000 is 2500, a twentieth of the budget 20000 is 1000
		t.Errorf("site entries should use 1000: %d", c.caps.sitemapEntries)
	}
	if got := c.effHostTotal(); got != 400 { // a fiftieth of the budget 20000
		t.Errorf("total entries should use 400: %d", got)
	}
	if len(notes) != 3 {
		t.Fatalf("all three were held down, each should say a line: %v", notes)
	}
	joined := strings.Join(notes, "\n")
	for _, want := range []string{"2000", "1000", "400"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the note must spell out what it actually uses %s:\n%s", want, joined)
		}
	}
	// control: what was not held down says nothing.
	c2 := newDeepUnitCrawler(t, 0)
	if notes := c2.SetCaps(CapOptions{DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 700, HostEntries: 30, HostEntriesTotal: 600}); len(notes) != 0 {
		t.Errorf("what was not held down should produce no note: %v", notes)
	}
}

// deep-mining per-host share: with the default 30, 10 of 40 chunks never get their turn; raised to 40 they
// are all fetched, and the global quota is unaffected.
func TestDeepPerHostRaisedTakesEffect(t *testing.T) {
	demand := func(c *Crawler) (granted int) {
		for i := 0; i < 40; i++ {
			if c.takeDeep(fmt.Sprintf("https://a.example.net/chunk-%02d.js", i)) {
				granted++
			}
		}
		return
	}
	def := newDeepUnitCrawler(t, 0)
	if g := demand(def); g != 30 {
		t.Fatalf("the default per host is 30, actually allowed %d", g)
	}
	if _, over, _, share := def.DeepBudget(); over != 10 || share != 30 {
		t.Errorf("default: 10 should never have got its turn, share 30: over=%d share=%d", over, share)
	}

	raised := newDeepUnitCrawler(t, 0)
	raised.SetCaps(CapOptions{DeepPerHost: 40})
	if g := demand(raised); g != 40 {
		t.Errorf("raised to 40 should allow all of them, got %d", g)
	}
	if used, over, limit, share := raised.DeepBudget(); over != 0 || share != 40 || used != 40 || limit != 120 {
		t.Errorf("after raising: used=%d over=%d limit=%d share=%d", used, over, limit, share)
	}
	// The global quota is still the master gate: raising the per-host share cannot get around it.
	capped := newDeepUnitCrawler(t, 0) // global 120
	capped.SetCaps(CapOptions{DeepPerHost: 500})
	granted := 0
	for i := 0; i < 200; i++ {
		if capped.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i)) {
			granted++
		}
	}
	if granted != 120 {
		t.Errorf("even 500 per host cannot get past the global 120, got %d", granted)
	}
}

// deep-mining global quota: with the default 120, 30 of 5 hosts at full share (150) never get their turn;
// raised to 150 they are all fetched.
func TestDeepFetchesRaisedTakesEffect(t *testing.T) {
	run := func(c *Crawler) (granted int) {
		for h := 0; h < 5; h++ {
			for i := 0; i < 30; i++ {
				if c.takeDeep(fmt.Sprintf("https://h%d.example.net/c%d.js", h, i)) {
					granted++
				}
			}
		}
		return
	}
	def := newDeepUnitCrawler(t, 0)
	if g := run(def); g != 120 {
		t.Fatalf("the default global is 120, got %d", g)
	}
	raised := newDeepUnitCrawler(t, 0)
	raised.SetCaps(CapOptions{DeepFetches: 150})
	if g := run(raised); g != 150 {
		t.Errorf("raised to 150 should allow all of them, got %d", g)
	}
	if _, over, limit, _ := raised.DeepBudget(); over != 0 || limit != 150 {
		t.Errorf("after raising over=%d limit=%d", over, limit)
	}
	// A lowered value is honoured (the user explicitly wants fewer fetched).
	low := newDeepUnitCrawler(t, 0)
	low.SetCaps(CapOptions{DeepFetches: 10})
	if g := run(low); g != 10 {
		t.Errorf("lowered to 10, actually allowed %d", g)
	}
	// The cumulative size gate is still not adjustable: raising the slots cannot get around it.
	big := newDeepUnitCrawler(t, 0)
	big.SetCaps(CapOptions{DeepFetches: 400, DeepPerHost: 400})
	big.noteDeepBytes(maxDeepBytes)
	if big.takeDeep("https://a.example.net/x.js") {
		t.Error("once the cumulative size is at the cap, nothing may be allowed however large the slots are raised")
	}
}

// The itemised ledger when a cap is reached: every URL that never got its turn is booked against the gate
// that stopped it, and the suggested value is computed from that.
func TestCapAdviceDeepAccounting(t *testing.T) {
	// Held back only by the per-host share: 40 chunks on one host.
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < 40; i++ {
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	adv := c.CapAdvice()
	if adv == nil || adv.Deep == nil {
		t.Fatalf("reaching the cap should produce a deep-mining suggestion: %+v", adv)
	}
	d := adv.Deep
	if d.OverHost != 10 || d.OverGlobal != 0 || d.NeedHost != 40 || d.HostShare != 30 || d.Limit != 120 {
		t.Errorf("the itemised ledger for the per-host share reaching its cap is wrong: %+v", d)
	}
	if d.NeedGlobal != 0 {
		t.Errorf("the global did not reach its cap, adjusting the global should not be suggested: %+v", d)
	}

	// Held back only by the global: the per-host share set to 500, global 120, 150 on one host.
	g := newDeepUnitCrawler(t, 0)
	g.SetCaps(CapOptions{DeepPerHost: 500})
	for i := 0; i < 150; i++ {
		g.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i))
	}
	d = g.CapAdvice().Deep
	if d.OverGlobal != 30 || d.OverHost != 0 || d.NeedGlobal != 150 || d.MaxEffectiveGlobal != 5000 {
		t.Errorf("the itemised ledger for the global reaching its cap is wrong: %+v", d)
	}
	// Following the suggested value is enough: raise the global to NeedGlobal and not one of the same
	// demands fails to get its turn.
	again := newDeepUnitCrawler(t, 0)
	again.SetCaps(CapOptions{DeepPerHost: 500, DeepFetches: d.NeedGlobal})
	for i := 0; i < 150; i++ {
		again.takeDeep(fmt.Sprintf("https://a.example.net/c%03d.js", i))
	}
	if _, over, _, _ := again.DeepBudget(); over != 0 || again.CapAdvice() != nil {
		t.Errorf("after adjusting to the suggested value the cap should no longer be reached: over=%d", over)
	}

	// The same URL held back by two gates at once (global and per host both full): booked once against
	// each, but counted as only one URL in the total.
	both := newDeepUnitCrawler(t, 0)
	both.SetCaps(CapOptions{DeepFetches: 30, DeepPerHost: 30})
	for i := 0; i < 35; i++ {
		both.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	d = both.CapAdvice().Deep
	if d.OverGlobal != 5 || d.OverHost != 5 || d.NeedGlobal != 35 || d.NeedHost != 35 {
		t.Errorf("the itemised ledger for two gates holding it back at once is wrong: %+v", d)
	}

	// control: no cap reached -> no suggestion.
	quiet := newDeepUnitCrawler(t, 0)
	for i := 0; i < 5; i++ {
		quiet.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i))
	}
	if quiet.CapAdvice() != nil {
		t.Error("no cap reached should produce no suggestion")
	}
}

// ---- robots.txt / sitemap ----

// capSitemapSite brings up a site: n URLs of one and the same template in sitemap.xml.
func capSitemapSite(t *testing.T, n int) *wktSite {
	t.Helper()
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		var locs []string
		for i := 0; i < n; i++ {
			locs = append(locs, fmt.Sprintf("%s/item/%d", origin, 1000+i))
		}
		// At most 3000 URLs are read from a single sitemap file, and splitting the excess across several
		// files would make the case depend on the index logic; here n <= 3000.
		fmt.Fprint(w, wktURLSet(locs...))
	})
}

// site entries: 500 by default; raised to 800 all 700 are adopted; the request count is unchanged (what is
// adopted more of are entries, not reads).
func TestSitemapEntriesRaisedTakesEffect(t *testing.T) {
	site := capSitemapSite(t, 700)
	def := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	defSeeds := wktSeeds(t, def)
	defHits := site.requests()
	if len(defSeeds) != 500 {
		t.Fatalf("the default should adopt 500, got %d", len(defSeeds))
	}
	if wk := def.WellKnownStats(); wk.Candidates != 700 || wk.Adopted != 500 {
		t.Fatalf("the default ledger: %+v", wk)
	}

	site.reset()
	raised := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
	raised.SetCaps(CapOptions{SitemapEntries: 800})
	seeds := wktSeeds(t, raised)
	if len(seeds) != 700 {
		t.Errorf("raised to 800 should adopt all 700, got %d", len(seeds))
	}
	if !reflect.DeepEqual(site.requests(), defHits) {
		t.Errorf("the reads requested should be the same as the default (what was raised is the adoption count, not the reads):\ndefault %v\nraised %v", defHits, site.requests())
	}
	if wk := raised.WellKnownStats(); wk.Candidates != 700 || wk.Adopted != 700 {
		t.Errorf("the ledger after raising: %+v", wk)
	}
	if adv := raised.CapAdvice(); adv != nil {
		t.Errorf("once everything is adopted there should be no suggestion left: %+v", adv.Sitemap)
	}

	// The suggestion when the default reaches its cap: it is now 500, adopting everything needs >= 700, and
	// at most 2500 takes effect under the default page count / budget.
	a := def.CapAdvice()
	if a == nil || a.Sitemap == nil {
		t.Fatal("the default reaching its cap should produce a site entries suggestion")
	}
	if s := a.Sitemap; s.Cap != 500 || s.Need != 700 || s.MaxEffective != 2500 || s.BoundBy != "max_pages" {
		t.Errorf("the site entries suggestion is wrong: %+v", s)
	}
}

// control: the default value 500 filled in, the default 0, and not calling SetCaps -- all three hand over
// word for word the same entries, and the same requests too.
func TestSitemapEntriesDefaultIsByteForByte(t *testing.T) {
	site := capSitemapSite(t, 700)
	var lists [][]string
	var hits [][]string
	for _, setup := range []func(*Crawler){
		func(*Crawler) {},
		func(c *Crawler) { c.SetCaps(CapOptions{}) },
		func(c *Crawler) { c.SetCaps(CapOptions{SitemapEntries: 500}) },
	} {
		site.reset()
		c := wktCrawler(t, []string{site.origin() + "/"}, nil, nil)
		setup(c)
		lists = append(lists, wktSeeds(t, c))
		hits = append(hits, site.requests())
	}
	for i := 1; i < len(lists); i++ {
		if !reflect.DeepEqual(lists[0], lists[i]) {
			t.Errorf("the entries handed over by setting %d differ from setting nothing", i)
		}
		if !reflect.DeepEqual(hits[0], hits[i]) {
			t.Errorf("the requests of setting %d differ from setting nothing:\n%v\n%v", i, hits[0], hits[i])
		}
	}
}

// site entries held down by half of Max pages: with 50000 filled in but --max-pages only 1200, only 600 are
// adopted.
func TestSitemapEntriesBoundedByMaxPages(t *testing.T) {
	site := capSitemapSite(t, 1500)
	c := wktCrawler(t, []string{site.origin() + "/"}, nil, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxPages = 1200
	})
	notes := c.SetCaps(CapOptions{SitemapEntries: 50000})
	seeds := wktSeeds(t, c)
	if len(seeds) != 600 {
		t.Errorf("half of Max pages 1200 is 600, actually adopted %d", len(seeds))
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "600") || !strings.Contains(notes[0], "Max pages") {
		t.Errorf("it should say it was held down to 600 by Max pages: %v", notes)
	}
	// A raised value is never less than the default.
	if len(seeds) < 500 {
		t.Errorf("raised yields less than the default 500 instead: %d", len(seeds))
	}
}

// ---- wildcard-discovered hosts ----

// capHostFixture brings up hosts discovered hosts, each with dirs directories in robots.txt that are all
// different from one another.
func capHostFixture(t *testing.T, hosts, dirs int) (apex *wktSite, found []*wktSite) {
	t.Helper()
	apex = wktHostSite(t, nil, nil)
	for i := 0; i < hosts; i++ {
		found = append(found, wktHostSite(t, func(string) string {
			var b strings.Builder
			for j := 0; j < dirs; j++ {
				fmt.Fprintf(&b, "Disallow: /dir%03d/\n", j)
			}
			return b.String()
		}, nil))
	}
	return apex, found
}

func perHostCount(seeds []string) map[string]int {
	per := map[string]int{}
	for _, s := range seeds {
		u, _ := url.Parse(s)
		per[u.Host]++
	}
	return per
}

// entries per discovered host: 15 by default; raised to 30 it takes 30 (half of the per-host page count 100,
// i.e. 50, does not hold it down).
func TestHostEntriesRaisedTakesEffect(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capHostFixture(t, 3, 40)
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }

	def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	for h, n := range perHostCount(wktSeeds(t, def)) {
		if n != 15 {
			t.Errorf("the default is 15 per host, %s has %d", h, n)
		}
	}
	raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	raised.SetCaps(CapOptions{HostEntries: 30})
	seeds := wktSeeds(t, raised)
	per := perHostCount(seeds)
	if len(per) != 3 {
		t.Fatalf("all three hosts should have entries: %v", per)
	}
	for h, n := range per {
		if n != 30 {
			t.Errorf("raised to 30, %s has %d", h, n)
		}
	}
	if len(seeds) != 90 {
		t.Errorf("3 x 30 = 90, got %d", len(seeds))
	}

	// Half of the per-host page count still holds it down: half of the page count 40 is 20, so even raised
	// to 100 there are only 20.
	pages := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 40 })
	pages.SetCaps(CapOptions{HostEntries: 100})
	for h, n := range perHostCount(wktSeeds(t, pages)) {
		if n != 20 {
			t.Errorf("half of the per-host page count 40 is 20, %s has %d", h, n)
		}
	}
	a := pages.CapAdvice()
	if a == nil || a.HostEntries == nil || !a.HostEntries.PerHostBoundByPages || a.HostEntries.PerHost != 20 {
		t.Errorf("when held down by the per-host page count it must say so, nobody should be sent to adjust the useless --host-entries: %+v", a)
	}
}

// total entries across discovered hosts: 300 by default (30 hosts x 15 = 450 held down to 300); raised to
// 450 everything is adopted.
func TestHostEntriesTotalRaisedTakesEffect(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capHostFixture(t, 30, 15) // exactly 15 candidates each, only the total cap holds anything back
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }

	def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	if n := len(wktSeeds(t, def)); n != 300 {
		t.Fatalf("the default total is 300, got %d", n)
	}
	wk := def.WellKnownStats()
	if wk.HostTotalCap != 300 || wk.HostTotalDropped != 150 {
		t.Errorf("the default ledger: total cap 300, 150 held outside the door by it: %+v", wk)
	}
	a := def.CapAdvice()
	if a == nil || a.HostEntries == nil || a.HostEntries.NeedTotal != 450 || a.HostEntries.TotalDropped != 150 {
		t.Fatalf("the suggestion for the total reaching its cap is wrong: %+v", a)
	}

	raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
	raised.SetCaps(CapOptions{HostEntriesTotal: a.HostEntries.NeedTotal})
	seeds := wktSeeds(t, raised)
	if len(seeds) != 450 {
		t.Errorf("raised to 450 as suggested should adopt everything, got %d", len(seeds))
	}
	if raised.CapAdvice() != nil {
		t.Errorf("once everything is adopted there should be no suggestion left: %+v", raised.CapAdvice().HostEntries)
	}

	// When the request budget is small a raised value is held down by a fiftieth of the budget: budget
	// 10000 -> 200 (still above the old rule's 50).
	small := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, c *Crawler) {
		c.MaxPagesPerHost = 100
		cfg.MaxRequests = 10000
	})
	notes := small.SetCaps(CapOptions{HostEntriesTotal: 450})
	if n := len(wktSeeds(t, small)); n != 200 {
		t.Errorf("under budget 10000 the raised total entries should be held down to 200, got %d", n)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "200") {
		t.Errorf("it should say it is using 200: %v", notes)
	}
}

// control: for the entries of wildcard hosts, the default / the default values filled in / not calling
// SetCaps are all word for word the same, and the requests too.
func TestHostEntriesDefaultIsByteForByte(t *testing.T) {
	apex, hosts := capHostFixture(t, 12, 25)
	tune := func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = 100 }
	var lists [][]string
	var reqs [][]int
	for _, setup := range []func(*Crawler){
		func(*Crawler) {},
		func(c *Crawler) { c.SetCaps(CapOptions{}) },
		func(c *Crawler) {
			c.SetCaps(CapOptions{HostEntries: 15, HostEntriesTotal: 300, DeepPerHost: 30, SitemapEntries: 500})
		},
	} {
		for _, h := range hosts {
			h.reset()
		}
		c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
		setup(c)
		lists = append(lists, wktSeeds(t, c))
		var counts []int
		for _, h := range hosts {
			counts = append(counts, len(h.requests()))
		}
		reqs = append(reqs, counts)
	}
	for i := 1; i < len(lists); i++ {
		if !reflect.DeepEqual(lists[0], lists[i]) {
			t.Errorf("the entries handed over by setting %d differ from setting nothing", i)
		}
		if !reflect.DeepEqual(reqs[0], reqs[i]) {
			t.Errorf("the request count of setting %d differs from setting nothing: %v vs %v", i, reqs[0], reqs[i])
		}
	}
}

// The candidate pool grows along with the adoption cap: the index holds 3 x 2500 = 7500 candidates and the
// default pool of 4000 cannot hold them (another 3500 never entered the pool);
// when site entries is raised to 5000 the pool has to grow until it holds all of them, otherwise the cap
// would be useless.
func TestSitemapEntriesPoolGrowsWithTheCap(t *testing.T) {
	site := newWktSite(t, func(w http.ResponseWriter, r *http.Request, origin string) {
		switch {
		case r.URL.Path == "/sitemap.xml":
			fmt.Fprint(w, wktIndex(origin+"/s0.xml", origin+"/s1.xml", origin+"/s2.xml"))
		case r.URL.Path == "/s0.xml" || r.URL.Path == "/s1.xml" || r.URL.Path == "/s2.xml":
			var locs []string
			for i := 0; i < 2500; i++ {
				locs = append(locs, fmt.Sprintf("%s/p%s/item/%d", origin, r.URL.Path[2:3], i))
			}
			fmt.Fprint(w, wktURLSet(locs...))
		default:
			http.NotFound(w, r)
		}
	})
	big := func(cfg *config.Config, _ *Crawler) {
		cfg.MaxPages = 20000     // half the page count, 10000, does not hold 5000 down
		cfg.MaxRequests = 400000 // a twentieth of the budget, 20000, does not hold it down either
	}
	def := wktCrawler(t, []string{site.origin() + "/"}, nil, big)
	if n := len(wktSeeds(t, def)); n != 500 {
		t.Fatalf("the default adopts 500, got %d", n)
	}
	if wk := def.WellKnownStats(); wk.Candidates != maxWellKnownPool || wk.PoolDropped != 3500 {
		t.Fatalf("the default pool of 4000 cannot hold 7500: %+v", wk)
	}

	raised := wktCrawler(t, []string{site.origin() + "/"}, nil, big)
	raised.SetCaps(CapOptions{SitemapEntries: 5000})
	if n := len(wktSeeds(t, raised)); n != 5000 {
		t.Errorf("raised to 5000 should adopt 5000, got %d", n)
	}
	if wk := raised.WellKnownStats(); wk.Candidates != 7500 || wk.PoolDropped != 0 {
		t.Errorf("after raising, the pool must hold all 7500: %+v", wk)
	}
}
