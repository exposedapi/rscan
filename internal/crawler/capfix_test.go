package crawler

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// Three problems found while reviewing RL3 (raising a cap actually lost things the default was able
// to adopt / able to fetch back, and the suggested values do not come as a set):
//
//  1. After raising --host-entries, hosts whose candidate count falls between (default slots, new
//     slots] switch from "round-robin by shape" to "document order"; when the total cap binds after
//     that, the entries of differing shapes that the default adopted are squeezed out by the first
//     few entries of one and the same template.
//  2. When the deep-mining global quota happens to be exactly full and only the per-host share is
//     holding anyone back, the advice is to raise the per-host share alone -- raising only that
//     eats into the global slots, and the hosts queued behind end up fetching nothing.
//  3. The two pieces of advice for host entries (per-host / total) do not come as a set: the total
//     is computed against the current per-host cap, so as soon as the per-host is raised it is not
//     enough any more, and the per-host advice was not clamped by half of "Pages per host".
//
// The tests below build these shapes out of loopback sites and then run with the suggested values,
// verifying "after following the advice it is no worse than the default and no longer hits a cap".

// capShapeHosts starts n discovered hosts, each sitemap holding the URLs that locs(origin) gives.
func capShapeHosts(t *testing.T, n int, locs func(origin string) []string) (apex *wktSite, hosts []*wktSite) {
	t.Helper()
	apex = wktHostSite(t, nil, nil)
	for i := 0; i < n; i++ {
		hosts = append(hosts, wktHostSite(t, nil, func(o string) string { return wktURLSet(locs(o)...) }))
	}
	return apex, hosts
}

// capNewsAndAreas is a sitemap of "one template + a number of entries that all differ": in document order the template comes first (very common in the real world).
func capNewsAndAreas(news, areas int) func(origin string) []string {
	return func(o string) []string {
		var locs []string
		for j := 0; j < news; j++ {
			locs = append(locs, fmt.Sprintf("%s/news/%d", o, 100+j))
		}
		for j := 1; j <= areas; j++ {
			locs = append(locs, fmt.Sprintf("%s/area%d/index", o, j))
		}
		return locs
	}
}

// capRun runs once over the same batch of sites with each of the given caps and returns an ordered
// list of entry identities (host index + path) along with the crawler.
// The identity carries no port, so that the two runs can be compared with each other.
func capRun(t *testing.T, apex *wktSite, hosts []*wktSite, caps *CapOptions, pagesPerHost int) (ids []string, c *Crawler) {
	t.Helper()
	index := map[string]int{}
	for i, h := range hosts {
		index[strings.TrimPrefix(h.origin(), "http://")] = i
	}
	for _, h := range hosts {
		h.reset()
	}
	c = wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(_ *config.Config, c *Crawler) { c.MaxPagesPerHost = pagesPerHost })
	if caps != nil {
		c.SetCaps(*caps)
	}
	for _, s := range wktSeeds(t, c) {
		u, _ := url.Parse(s)
		if i, ok := index[u.Host]; ok {
			ids = append(ids, fmt.Sprintf("%d%s", i, u.Path))
		}
	}
	return ids, c
}

func capSet(ids []string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		m[id] = true
	}
	return m
}

func capAreas(ids []string) int {
	n := 0
	for _, id := range ids {
		if strings.Contains(id, "/area") {
			n++
		}
	}
	return n
}

// When only the per-host cap is raised (the one piece of advice that is visible on its own in the
// panel), not one of the entries the default adopted may be lost.
// Shape A: 30 hosts, 12 /news/N each plus 8 /areaN that all differ, with the total cap of 300 binding.
// Shape B: 10 hosts, 25 /news/N each plus 15 /areaN, the default was never held back by the total
// (150 entries), and only after raising it to 40 as advised do the 400 entries hit the total.
func TestHostEntriesRaisedKeepsDefaultEntries(t *testing.T) {
	cases := []struct {
		name         string
		hosts        int
		news, areas  int
		raisedPerHos int
	}{
		{"A", 30, 12, 8, 22},
		{"B", 10, 25, 15, 40},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apex, hosts := capShapeHosts(t, tc.hosts, capNewsAndAreas(tc.news, tc.areas))
			def, _ := capRun(t, apex, hosts, nil, 100)
			raised, _ := capRun(t, apex, hosts, &CapOptions{HostEntries: tc.raisedPerHos}, 100)
			rs := capSet(raised)
			lost := 0
			for _, id := range def {
				if !rs[id] {
					lost++
				}
			}
			if lost > 0 {
				t.Errorf("the default adopted %d entries (/areaN among them %d), after raising only --host-entries %d it adopted %d entries (/areaN among them %d), %d entries present in the default and absent after raising",
					len(def), capAreas(def), tc.raisedPerHos, len(raised), capAreas(raised), lost)
			}
			if len(raised) < len(def) {
				t.Errorf("raising a cap must not make the number adopted smaller: %d -> %d", len(def), len(raised))
			}
		})
	}
}

// Following both pieces of advice from the panel (per-host + total) together, not one of the entries
// the default adopted may be lost either, and no cap is hit any more.
func TestHostAdviceFollowedKeepsDefaultsAndStopsTruncating(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 30, capNewsAndAreas(12, 8))
	def, dc := capRun(t, apex, hosts, nil, 100)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil || adv.HostEntries.NeedPerHost == 0 || adv.HostEntries.NeedTotal == 0 {
		t.Fatalf("the default run should give the host-entry advice as a set: %+v", adv)
	}
	h := adv.HostEntries
	raised, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: h.NeedPerHost, HostEntriesTotal: h.NeedTotal}, 100)
	rs := capSet(raised)
	for _, id := range def {
		if !rs[id] {
			t.Errorf("after adjusting as advised, %s that the default adopted was lost (default /areaN %d, after adjusting %d)", id, capAreas(def), capAreas(raised))
			break
		}
	}
	if len(raised) != 30*20 {
		t.Errorf("30 hosts with 20 candidates each, adjusting as advised should adopt all 600 entries, got %d (advice %+v)", len(raised), *h)
	}
	if a := rc.CapAdvice(); a != nil && a.HostEntries != nil {
		t.Errorf("after adjusting as advised no cap should be hit any more: %+v", *a.HostEntries)
	}
}

// The two pieces of advice must come as a set: the total has to be computed for "after each host is
// raised to the suggested value", not against the current per-host cap.
// 30 hosts with 25 candidates each that all differ: the default per-host 15 -> 450 entries pressed
// down to 300 by the total of 300; after the per-host is raised to 25, 750 are needed.
func TestHostAdviceIsJointlySufficient(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 30, func(o string) []string {
		var locs []string
		for j := 0; j < 25; j++ {
			locs = append(locs, fmt.Sprintf("%s/dir%02d/x", o, j))
		}
		return locs
	})
	_, dc := capRun(t, apex, hosts, nil, 0)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil {
		t.Fatalf("the default should hit a cap: %+v", adv)
	}
	h := adv.HostEntries
	if h.NeedPerHost != 25 || h.NeedTotal != 750 {
		t.Errorf("the advice must come as a set: per-host 25, total 30 x 25 = 750, got %+v", *h)
	}
	ids, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: h.NeedPerHost, HostEntriesTotal: h.NeedTotal}, 0)
	if len(ids) != 750 {
		t.Errorf("following both pieces of advice should adopt all 750 entries, got %d", len(ids))
	}
	if a := rc.CapAdvice(); a != nil && a.HostEntries != nil {
		t.Errorf("after following the advice no further adjustment should be asked for: %+v", *a.HostEntries)
	}
}

// When raising the per-host cap would make the total hit its cap although the default was never held
// back by the total, the advice for the total must be given as well (otherwise following the first
// piece runs straight into it again).
// 20 hosts with 40 candidates each: the default 20 x 15 = 300 fills the total exactly, with nothing
// held outside the door; raising the per-host to 40 needs 800.
func TestHostAdviceWarnsTotalBeforeItBinds(t *testing.T) {
	apex, hosts := capShapeHosts(t, 20, capNewsAndAreas(25, 15))
	_, dc := capRun(t, apex, hosts, nil, 0)
	adv := dc.CapAdvice()
	if adv == nil || adv.HostEntries == nil {
		t.Fatalf("the default should hit the per-host cap: %+v", adv)
	}
	h := adv.HostEntries
	if h.TotalDropped != 0 {
		t.Fatalf("the fixture requires that by default no entry is held outside the door by the total, got %d", h.TotalDropped)
	}
	if h.NeedPerHost != 40 || h.NeedTotal != 800 {
		t.Errorf("after the per-host is raised to 40 the total needs 800, the advice must give both together: %+v", *h)
	}
}

// The per-host advice must not exceed half of "Pages per host", and the total is computed against
// the per-host after the clamping too.
// 20 hosts with 60 candidates each, Pages per host 50 (half of it 25): the default 20 x 15 = 300;
// after raising it to 25, 500.
func TestHostAdviceIsClampedByPagesPerHost(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex, hosts := capShapeHosts(t, 20, func(o string) []string {
		var locs []string
		for j := 0; j < 60; j++ {
			locs = append(locs, fmt.Sprintf("%s/dir%02d/x", o, j))
		}
		return locs
	})
	def, dc := capRun(t, apex, hosts, nil, 50)
	if len(def) != 300 {
		t.Fatalf("fixture: the default should adopt 300 entries, got %d", len(def))
	}
	h := dc.CapAdvice().HostEntries
	if h.NeedPerHost != 60 || h.MaxEffectivePerHost != 25 || h.PerHostBoundByPages {
		t.Errorf("it wants 60 but half the page count allows only 25: both numbers must be stated, and the default 15 has not yet reached half the page count: %+v", *h)
	}
	if h.NeedTotal != 500 {
		t.Errorf("the total must be computed against the clamped per-host 25 = 500 (not 20 x 60 = 1200): %+v", *h)
	}
	ids, rc := capRun(t, apex, hosts, &CapOptions{HostEntries: 25, HostEntriesTotal: h.NeedTotal}, 50)
	if len(ids) != 500 {
		t.Errorf("per-host 25 and total 500 should adopt 500 entries, got %d", len(ids))
	}
	if a := rc.CapAdvice(); a == nil || a.HostEntries == nil || !a.HostEntries.PerHostBoundByPages || a.HostEntries.NeedTotal != 0 {
		t.Errorf("after following the advice all that is left is the per-host cap held down by half the page count, the total should not hit a cap any more: %+v", a)
	}
}

// Control: with no cap raised at all, the order in which the two candidate shapes (over / not over
// the default slots) are handed out is identical, character for character, to the setting that
// writes the default values out explicitly, and a host whose candidates do not exceed the default
// slots still keeps document order (the new logic did not switch it to round-robin).
func TestHostEntriesDefaultOrderUnchanged(t *testing.T) {
	wktNeedsOwnHosts(t)
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 6; i++ {
		shape := capNewsAndAreas(14, 6) // 20 entries, over 15: round-robin
		if i%2 == 0 {
			shape = capNewsAndAreas(10, 3) // 13 entries, not over 15: document order
		}
		hosts = append(hosts, wktHostSite(t, nil, func(o string) string { return wktURLSet(shape(o)...) }))
	}
	a, _ := capRun(t, apex, hosts, nil, 100)
	b, _ := capRun(t, apex, hosts, &CapOptions{HostEntries: 15, HostEntriesTotal: 300}, 100)
	c, _ := capRun(t, apex, hosts, &CapOptions{}, 100)
	if strings.Join(a, "|") != strings.Join(b, "|") || strings.Join(a, "|") != strings.Join(c, "|") {
		t.Errorf("default / default values written out explicitly / all 0 should hand out the same entries in the same order, character for character")
	}
	of := func(host int) (out []string) {
		for _, id := range a {
			if strings.HasPrefix(id, fmt.Sprintf("%d/", host)) {
				out = append(out, strings.TrimPrefix(id, fmt.Sprintf("%d", host)))
			}
		}
		return out
	}
	docOrder := of(0) // 13 entries: document order = the 10 /news first, the 3 /areaN after
	if len(docOrder) != 13 || docOrder[0] != "/news/100" || docOrder[9] != "/news/109" || docOrder[10] != "/area1/index" {
		t.Errorf("a host whose candidates do not exceed the default slots should keep document order: %v", docOrder)
	}
	rotated := of(1) // 15 picked out of 20: round-robin by the first path segment, the first round being news + 6 areas
	if len(rotated) != 15 || rotated[0] != "/news/100" || rotated[1] != "/area1/index" || rotated[6] != "/area6/index" || rotated[7] != "/news/101" {
		t.Errorf("a host whose candidates exceed the default slots should go round-robin by shape: %v", rotated)
	}
}

// ---- deep-mining: the global quota happens to be exactly full and only the per-host share is holding anyone back ----

// host a has 60 chunks (crawled first), b / c / d have 30 each, global 120.
func capDeepRun(t *testing.T, caps *CapOptions) (granted map[string]int, c *Crawler) {
	t.Helper()
	c = newDeepUnitCrawler(t, 0)
	if caps != nil {
		c.SetCaps(*caps)
	}
	granted = map[string]int{}
	for _, h := range []struct {
		name string
		n    int
	}{{"a", 60}, {"b", 30}, {"c", 30}, {"d", 30}} {
		for i := 0; i < h.n; i++ {
			if c.takeDeep(fmt.Sprintf("https://%s.example.net/chunk-%02d.js", h.name, i)) {
				granted[h.name]++
			}
		}
	}
	return granted, c
}

func TestDeepAdviceNamesGlobalWhenItIsExactlyFull(t *testing.T) {
	def, c := capDeepRun(t, nil)
	if def["a"] != 30 || def["b"] != 30 || def["c"] != 30 || def["d"] != 30 {
		t.Fatalf("fixture: the default is 30 for each, got %v", def)
	}
	d := c.CapAdvice().Deep
	if d == nil || d.OverGlobal != 0 || d.OverHost != 30 || d.NeedHost != 60 {
		t.Fatalf("fixture: only the per-host share is holding anyone back: %+v", d)
	}
	if d.NeedGlobal != 150 {
		t.Errorf("the global quota happens to be exactly full (120/120), so raising the per-host will eat into it: the advice must give --deep-fetches 150 at the same time, got %+v", *d)
	}
	if d.MaxEffectiveGlobal == 0 {
		t.Errorf("once global advice is given it must state how far it can take effect at most: %+v", *d)
	}

	// following the per-host piece alone: host d, queued behind, is squeezed out (this is exactly why the advice must come as a set).
	only, _ := capDeepRun(t, &CapOptions{DeepPerHost: d.NeedHost})
	if only["d"] >= def["d"] {
		t.Logf("Hint: raising the per-host share alone did not squeeze out d (%v), the fixture has lost its meaning", only)
	}
	// following both pieces together: no host gets less than the default, and everything is fetched back.
	both, bc := capDeepRun(t, &CapOptions{DeepPerHost: d.NeedHost, DeepFetches: d.NeedGlobal})
	for h, n := range def {
		if both[h] < n {
			t.Errorf("host %s: the default is %d, after following both pieces of advice there are only %d", h, n, both[h])
		}
	}
	if both["a"] != 60 {
		t.Errorf("all 60 chunks of a should be fetched back: %v", both)
	}
	if bc.CapAdvice() != nil {
		t.Errorf("after following both no cap should be hit any more: %+v", bc.CapAdvice().Deep)
	}
}

// Control: while the global quota still has room to spare, raising the per-host share will not eat
// into the global slots, so there is no need to give global advice as well.
func TestDeepAdviceSkipsGlobalWhenThereIsRoom(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	for i := 0; i < 40; i++ { // only one host: already allowed 30 + never got its turn 10 = 40 < 120
		c.takeDeep(fmt.Sprintf("https://a.example.net/c%02d.js", i))
	}
	d := c.CapAdvice().Deep
	if d.NeedGlobal != 0 || d.MaxEffectiveGlobal != 0 {
		t.Errorf("while the global still has room to spare it should not advise raising the global: %+v", *d)
	}
}

// ---- the suggested values stay within the option's own max value ----

func TestCapAdviceNeedsAreClampedToOptionMaxima(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	c.deepAcct = deepAccount{
		used: 4800, overGlobal: 1, overUnion: 900, over: map[string]bool{"x": true},
	}
	if d := c.CapAdvice().Deep; d == nil || d.NeedGlobal != MaxDeepFetchesOpt {
		t.Errorf("the global advice 4800+900 should be clamped to the max value %d: %+v", MaxDeepFetchesOpt, d)
	}

	w := newDeepUnitCrawler(t, 0)
	w.wk = WellKnownStats{HostQuota: 15, HostTotalCap: 300, HostQuotaDropped: 1, HostQuotaNeed: 900, HostNeedPerHost: 900, HostNeedTotal: 9000}
	h := w.CapAdvice().HostEntries
	if h == nil || h.NeedPerHost != MaxHostEntriesOpt || h.NeedTotal != MaxHostEntriesTotalOpt {
		t.Errorf("the host-entry advice should be clamped to %d / %d: %+v", MaxHostEntriesOpt, MaxHostEntriesTotalOpt, h)
	}
}

// ---- the picking function itself ----

// Raising the slots must not change the first keep entries: the round-robin output has nothing to do
// with max, only the truncation position differs. What the default adopted therefore certainly still
// comes first.
func TestPickRoundRobinKeepKeepsTheDefaultPrefix(t *testing.T) {
	var urls []string
	for i := 0; i < 12; i++ {
		urls = append(urls, fmt.Sprintf("https://h/news/%d", i))
	}
	for i := 1; i <= 8; i++ {
		urls = append(urls, fmt.Sprintf("https://h/area%d/x", i))
	}
	def := pickRoundRobin(urls, 15, firstSegmentKey)
	for _, max := range []int{16, 18, 20, 25, 100} {
		got := pickRoundRobinKeep(urls, max, 15, firstSegmentKey)
		if len(got) != min(max, len(urls)) {
			t.Errorf("max=%d should hand out %d, got %d", max, min(max, len(urls)), len(got))
		}
		if strings.Join(got[:15], "|") != strings.Join(def, "|") {
			t.Errorf("max=%d: the first 15 the default picked should come first unchanged: %v / %v", max, def, got[:15])
		}
	}
	// keep == max is pickRoundRobin itself (the default path, character for character); when the candidates do not exceed keep they are handed out unchanged.
	for _, max := range []int{3, 15, 20, 30} {
		if a, b := pickRoundRobin(urls, max, firstSegmentKey), pickRoundRobinKeep(urls, max, max, firstSegmentKey); strings.Join(a, "|") != strings.Join(b, "|") {
			t.Errorf("when keep == max it should be identical to pickRoundRobin (max=%d)", max)
		}
	}
	if got := pickRoundRobinKeep(urls, 40, 20, firstSegmentKey); strings.Join(got, "|") != strings.Join(urls, "|") {
		t.Errorf("20 candidates do not exceed keep=20: they should be handed out unchanged")
	}
	if got := pickRoundRobinKeep(urls, 0, 0, firstSegmentKey); got != nil {
		t.Errorf("max <= 0 hands out nil")
	}
}

func TestHostKeepOrder(t *testing.T) {
	for _, tc := range []struct{ quota, pph, want int }{
		{15, 0, 15},   // default, no Pages per host limit
		{15, 100, 15}, // half the page count, 50, did not hold it down
		{10, 20, 10},  // half the page count, 10, did hold it down: quota was 10 anyway, identical to the default
		{22, 100, 15}, // raised: keep still stops at the default 15
		{22, 20, 10},  // raised but held down to 10 by half the page count: the raise did not take effect (quota was already held down to 10 at the call site), so here it is only 10 too
		{5, 100, 5},   // lowered: never above quota
	} {
		quota := tc.quota
		if tc.pph > 0 && tc.pph/2 < quota {
			quota = tc.pph / 2 // identical to the holding-down in seedDiscovered
		}
		if got := hostKeepOrder(quota, tc.pph); got != tc.want {
			t.Errorf("hostKeepOrder(quota=%d, pph=%d) = %d, want %d", quota, tc.pph, got, tc.want)
		}
	}
}

// ---- the total advice must be able to take effect under a small budget too ----

// When the request budget is below sixty thousand, the default total = budget / 200 (< 300). If the
// total value the panel advises is not above 300, it is taken for the "default" or held back down by
// the old rule, so following the advice amounts to no adjustment at all. The shape from the review:
// 18 hosts with 15 entries each and a budget of thirty thousand -> the default adopts only 150
// entries, the advice is 270, and filling in 270 still yields only 150.
func TestHostTotalAdviceWorksUnderSmallBudget(t *testing.T) {
	wktNeedsOwnHosts(t)
	for _, tc := range []struct {
		name         string
		hosts        int
		wantDefault  int
		wantNeed     int
		wantAdoptNew int
	}{
		{"suggested value below 300", 18, 150, 270, 270},
		{"suggested value is exactly 300", 20, 150, 301, 300}, // 300 is the marker for "default", so the advice has to give 301
	} {
		t.Run(tc.name, func(t *testing.T) {
			apex, hosts := capHostFixture(t, tc.hosts, 15)
			tune := func(cfg *config.Config, c *Crawler) {
				c.MaxPagesPerHost = 100
				cfg.MaxRequests = 30000
			}
			def := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
			if n := len(wktSeeds(t, def)); n != tc.wantDefault {
				t.Fatalf("fixture: under a budget of thirty thousand the default should adopt %d entries, got %d", tc.wantDefault, n)
			}
			h := def.CapAdvice().HostEntries
			if h == nil || h.NeedTotal != tc.wantNeed {
				t.Fatalf("the advised total should be %d: %+v", tc.wantNeed, h)
			}
			raised := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), tune)
			raised.SetCaps(CapOptions{HostEntriesTotal: h.NeedTotal})
			if n := len(wktSeeds(t, raised)); n != tc.wantAdoptNew {
				t.Errorf("filling in --host-entries-total %d as advised should adopt %d entries, got %d", h.NeedTotal, tc.wantAdoptNew, n)
			}
			if a := raised.CapAdvice(); a != nil && a.HostEntries != nil && a.HostEntries.NeedTotal > 0 {
				t.Errorf("after following the advice no further adjustment of the total should be asked for: %+v", *a.HostEntries)
			}
		})
	}
}

// ---- the ledger for the cumulative-size gate ----

// Once the 256 MB cumulative size is reached, the URLs it holds back are recorded under OverBytes
// and the advice states truthfully that "this one has no option"; however large the slots are set,
// they will not let anything past it, so no advice to raise --deep-fetches / --deep-per-host is
// given for it either.
func TestDeepAdviceBooksTheByteCap(t *testing.T) {
	c := newDeepUnitCrawler(t, 0)
	c.noteDeepBytes(maxDeepBytes)
	for i := 0; i < 5; i++ {
		if c.takeDeep(fmt.Sprintf("https://a.example.net/c%d.js", i)) {
			t.Fatalf("nothing should be let through once the size is at the cap")
		}
	}
	d := c.CapAdvice().Deep
	if d == nil || d.OverBytes != 5 || d.BytesCapMB != maxDeepBytes>>20 {
		t.Fatalf("the 5 URLs held back by size should be recorded under OverBytes, with the %d MB ceiling stated: %+v", maxDeepBytes>>20, d)
	}
	if d.OverGlobal != 0 || d.OverHost != 0 || d.NeedGlobal != 0 || d.NeedHost != 0 {
		t.Errorf("when only size is holding things back there should be no advice to raise the slots (raising them still would not let them past): %+v", *d)
	}
}
