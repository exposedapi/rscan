package scanner

import (
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// domTopN is the number of ranks in the site-wide parameter-name ranking that actually get used:
// at most maxDOMParamsPerPage names are taken per page, and the page's own names (URL query
// string, injection points, mined from scripts) come before the site-wide names, so not one name
// beyond the top domTopN of the site-wide ranking ever gets its turn (for the derivation see
// domTargetParamKeep).
const domTopN = maxDOMParamsPerPage

// domKeepN is the number of ranks the index actually keeps. Keeping only 12 is not enough in the
// extreme case of "a name with leading or trailing whitespace": in the ranking "q" and " q " are
// two names, but when they are merged they are treated as the same one (mergeDOMNames trims the
// whitespace first), so the rank they occupy yields no name, and genuinely filling all 12 slots
// means looking a few ranks further down. BuildDOMTargets looks at the top domTargetParamKeep
// ranks, and taking the same number here makes the names match it one for one; in the normal case
// the depth is still no more than 12.
const domKeepN = domTargetParamKeep

// domIndex is the incremental version of the "site-wide parameter-name ranking" half of
// BuildDOMTargets, used only by the settlement gate of parallel DOM mode: while the crawl runs it
// maintains, for every name, the number of pages it appears on site-wide, plus the top domKeepN
// of the ranking.
//
// It is only a temporary snapshot: which names will finally be tested is still computed on the
// spot by BuildDOMTargets after the crawl ends, and the ranking here only decides "which batch to
// test early". So it is allowed to diverge from the final ranking (a divergence only turns into a
// re-check in the wrap-up stage); what is not allowed is testing less because of it -- testing
// less is caught by the wrap-up stage, which tops up item by item against the final names, see
// domresume.go.
//
// The counting basis is identical to BuildDOMTargets item for item: the number of pages a name
// appears on = the number of targets that carry it themselves
// + the number of pages whose scripts mined it and which do not carry the name themselves. The
// counts only go up, never down (with the exception of a duplicate page key being overwritten,
// see AddPage), so the top domKeepN can only be squeezed into by "names whose count has changed",
// and a full re-rank is not needed every time.
//
// Memory: it stores only the name counts and the slice headers of each page's script names
// (sharing the same underlying array with the crawler); it does not copy the site-wide name list
// for any target.
type domIndex struct {
	own      map[string]map[string]struct{} // target key -> the names the target carries itself (from injection points)
	minedOf  map[string][]string            // page key -> the names mined from that page's scripts (slice headers only)
	minedSeq map[string]uint64              // page key -> the write sequence number of those names
	ownCnt   map[string]int
	minCnt   map[string]int
	tier     map[string]int // name -> tier score (only recognised high-value names have one, the rest are 0)

	top     []string            // the top domKeepN of the current site-wide ranking
	changed map[string]struct{} // names whose count changed since the last ranking
	full    bool                // a count has decreased: the next ranking must be recomputed in full (happens only when a duplicate page key is overwritten)

	pages int // the number of completed pages absorbed so far (the unit of "time")
	// lastChange[d] is the pages value at the moment the "member set" of the prefix top[:d] last
	// changed (d = 1..domKeepN).
	lastChange [domKeepN + 1]int
}

func newDOMIndex() *domIndex {
	return &domIndex{
		own:      map[string]map[string]struct{}{},
		minedOf:  map[string][]string{},
		minedSeq: map[string]uint64{},
		ownCnt:   map[string]int{},
		minCnt:   map[string]int{},
		tier:     map[string]int{},
		changed:  map[string]struct{}{},
	}
}

func (ix *domIndex) freq(n string) int { return ix.ownCnt[n] + ix.minCnt[n] }

func (ix *domIndex) tierOf(n string) int {
	if t, ok := ix.tier[n]; ok {
		return t
	}
	t := 0
	if sc := crawler.ParamNameScore(n); sc >= crawler.HighValueParamScore {
		t = sc
	}
	ix.tier[n] = t
	return t
}

// AddPoint absorbs a new injection point. Same basis as BuildDOMTargets: request header and
// Cookie points do not count.
func (ix *domIndex) AddPoint(pt *model.InjectionPoint) {
	if pt == nil || pt.Base == nil || pt.Location == model.LocHeader || pt.Location == model.LocCookie {
		return
	}
	key := stripFragment(pt.Base.URL)
	m := ix.own[key]
	if m == nil {
		m = map[string]struct{}{}
		ix.own[key] = m
	}
	// The pseudo-name filter must use word for word the same basis as BuildDOMTargets
	// (domsource.go), otherwise the name sets of the early stage and of the wrap-up stage disagree:
	// the append / seg0..segN of path points would waste the 12 slots each page has, and would also
	// squeeze into the site-wide ranking because they "appear on almost every path shape", pushing
	// out the names that were genuinely mined -- so the pages that should have been "tested early
	// and then simply skipped" all turn into re-checks, and browser visits rise by several
	// percentage points out of nowhere.
	//
	// The position must line up too: BuildDOMTargets only continues after touch(key), so the key
	// still counts as a DOM target. So here too ix.own[key] must be created before returning --
	// returning early would make the keys that have "only path points and no page event"
	// (addPathPoints is fed URLs with the query string removed, and such keys are very common)
	// vanish entirely from the early queue, which is another kind of negative optimisation.
	if isPseudoNameLocation(pt.Location) {
		return
	}
	if _, ok := m[pt.Name]; ok {
		return
	}
	m[pt.Name] = struct{}{}
	ix.ownCnt[pt.Name]++
	// This page's scripts mined a parameter of the same name earlier and it was already counted
	// once: it is now recorded as "its own" instead, and the total does not change.
	if minedHas(ix.minedOf[key], pt.Name) {
		ix.minCnt[pt.Name]--
		return
	}
	ix.changed[pt.Name] = struct{}{}
}

func minedHas(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// AddPage absorbs a page whose fetch has completed: it records the names mined from the scripts
// and advances "time" by one notch.
//
// The same landing URL may be fetched from several entries. What BuildDOMTargets sees is the copy
// "written last" in jsParams, whereas this event is only registered at the very end of fetchOne,
// so the order of the events may disagree with the order of the writes -- hence the comparison by
// Seq: only a Seq not smaller than the one already recorded replaces it (on replacement the old
// counts are deducted first, and the ranking must be recomputed in full once).
func (ix *domIndex) AddPage(p crawler.DonePage) {
	ix.pages++
	if len(p.Mined) == 0 {
		return
	}
	key := stripFragment(p.URL)
	prev, hasPrev := ix.minedOf[key]
	if hasPrev && p.Seq < ix.minedSeq[key] {
		return // the copy written later is already in place
	}
	own := ix.own[key]
	if hasPrev {
		seenPrev := make(map[string]struct{}, len(prev))
		for _, n := range prev {
			if _, dup := seenPrev[n]; dup {
				continue
			}
			seenPrev[n] = struct{}{}
			if _, ok := own[n]; ok {
				continue
			}
			ix.minCnt[n]--
			ix.changed[n] = struct{}{}
			ix.full = true
		}
	}
	ix.minedOf[key] = p.Mined
	ix.minedSeq[key] = p.Seq
	var seen map[string]struct{}
	if len(p.Mined) > 1 {
		seen = make(map[string]struct{}, len(p.Mined))
	}
	for _, n := range p.Mined {
		if seen != nil {
			if _, dup := seen[n]; dup {
				continue
			}
			seen[n] = struct{}{}
		}
		if _, ok := own[n]; ok {
			continue
		}
		ix.minCnt[n]++
		ix.changed[n] = struct{}{}
	}
}

func (ix *domIndex) less(a, b string) bool {
	ta, tb := ix.tierOf(a), ix.tierOf(b)
	if ta != tb {
		return ta > tb
	}
	fa, fb := ix.freq(a), ix.freq(b)
	if fa != fb {
		return fa > fb
	}
	return a < b
}

// Rerank merges the names that have changed since last time into the ranking, and registers
// which ordered prefixes had their member set change.
// The complexity depends only on the number of changed names, not on the total number of
// site-wide names (except for the one full recomputation after a duplicate page key is
// overwritten).
func (ix *domIndex) Rerank() {
	if len(ix.changed) == 0 && !ix.full {
		return
	}
	cand := make([]string, 0, len(ix.top)+len(ix.changed))
	cand = append(cand, ix.top...)
	if ix.full {
		ix.full = false
		for n := range ix.ownCnt {
			cand = append(cand, n)
		}
		for n := range ix.minCnt {
			cand = append(cand, n)
		}
	}
	for n := range ix.changed {
		cand = append(cand, n)
	}
	clear(ix.changed)
	sort.Slice(cand, func(i, j int) bool { return ix.less(cand[i], cand[j]) })
	out := make([]string, 0, domKeepN)
	var prev string
	for i, n := range cand {
		if i > 0 && n == prev {
			continue
		}
		prev = n
		if ix.freq(n) <= 0 {
			continue
		}
		out = append(out, n)
		if len(out) == domKeepN {
			break
		}
	}
	// Compare prefix by prefix whether the "member set" has changed. Settlement looks at the set
	// and not at the order: a page takes "those of the top d ranks that are not among its own
	// names", and the order of the names inside the prefix does not affect which ones it takes
	// (see Plan).
	old := ix.top
	ix.top = out
	for d := 1; d <= domKeepN; d++ {
		if !samePrefixSet(old, ix.top, d) {
			ix.lastChange[d] = ix.pages
		}
	}
}

// samePrefixSet compares the member sets of a[:d] and b[:d] (the part short of d counts as an
// empty slot, so a longer list also counts as a change).
func samePrefixSet(a, b []string, d int) bool {
	var x, y [domKeepN]string
	for i := 0; i < d; i++ {
		if i < len(a) {
			x[i] = a[i]
		}
		if i < len(b) {
			y[i] = b[i]
		}
	}
	xs, ys := x[:d], y[:d]
	sort.Strings(xs)
	sort.Strings(ys)
	for i := range xs {
		if xs[i] != ys[i] {
			return false
		}
	}
	return true
}

// Top returns the top domKeepN of the current site-wide ranking (read-only; a re-rank swaps in a
// whole new slice, the old one is never modified).
func (ix *domIndex) Top() []string { return ix.top }

// GateParams holds the two parameters of the settlement gate.
type GateParams struct {
	// Warmup is how many completed pages must be absorbed at the least before pages that "depend
	// on the site-wide ranking" are released.
	Warmup int
	// Stable is for how many consecutive completed pages a given ranking prefix must stay
	// unchanged before it counts as "settled".
	Stable int
}

// DefaultGate holds the default gate parameters; the basis for them is a replay of two real
// crawl event streams (see domstream_sim_test.go).
var DefaultGate = GateParams{Warmup: 60, Stable: 150}

// Settled reports whether a page with dependency depth d can be released now: d = 0 (no
// dependency on the site-wide ranking at all) always can; otherwise it requires that at least
// Warmup completed pages have been absorbed and that the member set of top[:d] has not changed
// for Stable consecutive completed pages.
func (ix *domIndex) Settled(g GateParams, d int) bool {
	if d <= 0 {
		return true
	}
	if d > domKeepN {
		d = domKeepN
	}
	return ix.pages >= g.Warmup && ix.pages-ix.lastChange[d] >= g.Stable
}

// Pages is the number of completed pages absorbed so far.
func (ix *domIndex) Pages() int { return ix.pages }

// MinedOf returns the script names currently registered for the page (identical to
// BuildDOMTargets taking jsParams[key]).
func (ix *domIndex) MinedOf(key string) []string { return ix.minedOf[key] }

// OwnNames returns the names the target carries itself (sorted, identical to how own is taken in
// BuildDOMTargets).
func (ix *domIndex) OwnNames(key string) []string {
	m := ix.own[key]
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Plan computes, from the current ranking, the names a target is to be tested with now, together
// with the depth to which it depends on the site-wide ranking.
//
// The names come from calling the very same set of functions BuildDOMTargets uses (mergeDOMNames
// + dedupeNames), so "if the site-wide ranking were the final ranking right now, what you get
// would be the final names" is built in by construction, not a coincidence.
//
// Depth d: the names of this target depend only on the top d of the site-wide ranking (as a
// member set). d = 0 means that the names carried by the URL + carried by the target + mined from
// the scripts already fill all 12, so not one entry of the site-wide ranking is used -- such a
// target is unaffected by changes in the ranking and does not need to wait. The depth goes up to
// domKeepN at most. Note that d = 0 only says "it does not depend on the site-wide ranking": the
// names the target carries itself may still grow later (a form discovered only on a later page),
// and that case will still turn into one re-check in the wrap-up stage.
func (ix *domIndex) Plan(key string, mined []string) (names []string, depth int) {
	own := ix.OwnNames(key)
	top := ix.top
	names = dedupeNames(key, mergeDOMNames(own, mined, top, domTargetParamKeep), maxDOMParamsPerPage)

	base := uniqueBase(key, own, mined)
	if len(base) >= maxDOMParamsPerPage {
		return names, 0
	}
	// After base, count off the site-wide names one by one, counting the same way as mergeDOMNames
	// / dedupeNames: trim leading and trailing whitespace first, and names that are empty or have
	// already appeared (including ones repeated within the ranking itself) take up no slot.
	seen := make(map[string]struct{}, len(base)+maxDOMParamsPerPage)
	for _, n := range base {
		seen[n] = struct{}{}
	}
	need := maxDOMParamsPerPage - len(base)
	for i, g := range top {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		need--
		if need == 0 {
			return names, i + 1
		}
	}
	// The names in the ranking are not enough to fill up: from now on any new name would change
	// the result, so it depends on the whole ranking.
	return names, domKeepN
}

// uniqueBase is the stretch of dedupeNames that comes "before the site-wide names": the query
// names the URL carries itself (sorted) + the ones the target carries itself + the ones mined
// from the scripts, with leading and trailing whitespace trimmed, duplicates removed and empties
// dropped.
func uniqueBase(rawURL string, own, mined []string) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" {
			return
		}
		if _, ok := seen[n]; ok {
			return
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if u, err := url.Parse(rawURL); err == nil {
		var q []string
		for k := range u.Query() {
			q = append(q, k)
		}
		sort.Strings(q)
		for _, k := range q {
			add(k)
		}
	}
	for _, n := range own {
		add(n)
	}
	for _, n := range mined {
		add(n)
	}
	return out
}
