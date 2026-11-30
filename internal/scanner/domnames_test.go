package scanner

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// Cases for the ordering and the memory cap of the DOM detection's candidate parameter names.
//
// buildSlots takes only the first 12 names per page (dedupeNames' limit). BuildDOMTargets used to
// copy "the page itself + the page scripts + every site-wide name (ASCII sorted)" into every target
// as it was: first, the names ranked after the first 12 are never of any use, yet one copy of them
// had to be stored for every page (measured at 8.5k pages x 3k names, 442MB extra on the heap);
// second, the first 12 are the ones earliest in the alphabet, which has nothing to do with "who
// should be tested first", while the built-in fall-back names q, url, redirect and the rest are
// ranked last and never get their turn.

func dnPage(i int) string { return fmt.Sprintf("https://a.example.com/p%d", i) }

func dnPoint(page, name string) *model.InjectionPoint {
	return &model.InjectionPoint{
		Base:     &model.Request{Method: http.MethodGet, URL: page, BodyKind: model.BodyNone},
		Location: model.LocQuery, Name: name,
	}
}

func dnTarget(t *testing.T, ts []DOMTarget, page string) DOMTarget {
	t.Helper()
	for _, x := range ts {
		if x.URL == page {
			return x
		}
	}
	t.Fatalf("no target for page %s", page)
	return DOMTarget{}
}

// dnQueryNames is the names the DOM detection really probes: it goes through the same buildSlots as
// the real flow.
func dnQueryNames(target DOMTarget) []string {
	var out []string
	for _, s := range buildSlots(target, "xqtest01", maxDOMParamsPerPage) {
		if s.kind == slotQuery {
			out = append(out, s.param)
		}
	}
	return out
}

func dnIndex(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

// The number of names kept per target must leave room beyond the 12 dedupeNames actually takes,
// otherwise truncation would change the result.
func TestDOMTargetKeepCoversSlotLimit(t *testing.T) {
	if domTargetParamKeep < maxDOMParamsPerPage*2 {
		t.Errorf("only %d names are kept per target while %d are taken per page: the names the page URL carries itself take up part of that, so the margin is not enough",
			domTargetParamKeep, maxDOMParamsPerPage)
	}
}

// Proof that truncation preserves behaviour: on random input, the first 12 dedupeNames takes before
// and after truncation are completely identical.
//
// This is the premise on which the memory cap rests. dedupeNames first puts in the names the page URL
// carries itself (at most 12), then puts in the names from the list that have not appeared yet, one
// after another, until 12 have been taken. Among the first K of the deduplicated list (K >= 12), at
// most (the number of the URL's own names) have already been put in, so there are always enough left
// -- not one of the names further down gets its turn. Here random input is used to put that reasoning
// through the mill, with particular attention to duplicate names, blanks, and the case where the
// URL's own names overlap with the list.
func TestTruncationKeepsFirstTwelveIdentical(t *testing.T) {
	rng := rand.New(rand.NewSource(20240607))
	universe := make([]string, 300)
	for i := range universe {
		universe[i] = fmt.Sprintf("n%03d", i)
	}
	pick := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			switch r := rng.Intn(20); {
			case r == 0:
				out[i] = ""
			case r == 1:
				out[i] = "  " + universe[rng.Intn(len(universe))] + " " // the same name with whitespace
			default:
				out[i] = universe[rng.Intn(len(universe))]
			}
		}
		return out
	}
	const huge = 1 << 30
	for iter := 0; iter < 3000; iter++ {
		own, mined, globals := pick(rng.Intn(16)), pick(rng.Intn(120)), pick(rng.Intn(600))
		// the names the page URL carries itself: 0-14 of them, some overlapping with the list
		q := url.Values{}
		for _, n := range pick(rng.Intn(15)) {
			if n = strings.TrimSpace(n); n != "" {
				q.Set(n, "1")
			}
		}
		page := "https://a.example.com/p?" + q.Encode()

		full := mergeDOMNames(own, mined, globals, huge)
		want := dedupeNames(page, full, maxDOMParamsPerPage)
		for _, keep := range []int{maxDOMParamsPerPage, 24, domTargetParamKeep} {
			got := dedupeNames(page, mergeDOMNames(own, mined, globals, keep), maxDOMParamsPerPage)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("input set %d, the first 12 changed when keeping %d:\n  before truncation %v\n  after truncation %v\n  page %s",
					iter, keep, want, got, page)
			}
		}
		// the merge itself does not change the result either: the first 12 are the same as those
		// taken from "the three stretches joined end to end as they are"
		raw := append(append(append([]string{}, own...), mined...), globals...)
		if base := dedupeNames(page, raw, maxDOMParamsPerPage); strings.Join(base, ",") != strings.Join(want, ",") {
			t.Fatalf("input set %d, the dedup merge changed the result:\n  as it was %v\n  merged %v", iter, base, want)
		}
	}
}

// The names stored per target have a cap and do not grow with the site-wide name count.
func TestBuildDOMTargetsBoundsPerTargetNames(t *testing.T) {
	const pages, names = 400, 3000
	jsParams := map[string][]string{}
	var pageList []string
	for i := 0; i < pages; i++ {
		p := dnPage(i)
		pageList = append(pageList, p)
		var ns []string
		for j := 0; j < 8; j++ {
			ns = append(ns, fmt.Sprintf("gname%04d", (i*8+j)%names))
		}
		jsParams[p] = ns
	}
	// hang all 3000 names on the first page as well, so the site-wide name pool holds 3000
	for j := 0; j < names; j++ {
		jsParams[dnPage(0)] = append(jsParams[dnPage(0)], fmt.Sprintf("gname%04d", j))
	}

	targets := BuildDOMTargets(pageList, nil, jsParams, nil)
	if len(targets) != pages {
		t.Fatalf("there should be %d targets, got %d", pages, len(targets))
	}
	total := 0
	for _, tg := range targets {
		if len(tg.Params) > domTargetParamKeep {
			t.Fatalf("%s stored %d names, over the cap %d", tg.URL, len(tg.Params), domTargetParamKeep)
		}
		total += len(tg.Params)
	}
	if total > pages*domTargetParamKeep {
		t.Errorf("all the targets stored %d names in all, over %d x %d", total, pages, domTargetParamKeep)
	}
}

// Ordering: the page itself > what was mined from the page scripts (keeping the order they came in,
// no longer re-sorted alphabetically) > site-wide names.
func TestBuildDOMTargetsPageOwnThenPageMinedInGivenOrder(t *testing.T) {
	page := dnPage(1)
	mined := []string{"zz_last_alpha", "mm_middle", "aa_first_alpha"} // deliberately not alphabetical, this is the ranking settled during mining
	targets := BuildDOMTargets([]string{page},
		[]*model.InjectionPoint{dnPoint(page, "own_b"), dnPoint(page, "own_a")},
		map[string][]string{page: mined}, nil)
	got := dnTarget(t, targets, page).Params

	want := []string{"own_a", "own_b", "zz_last_alpha", "mm_middle", "aa_first_alpha"}
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("the first %d places should be %v, got %v", len(want), want, got)
		}
	}
}

// Site-wide names: recognised high-value names (the ones with a high score) rank first, those with
// the same score rank by how many pages they appear on, and the site's own invented names rank behind
// them, also by the number of pages they appear on.
func TestBuildDOMTargetsGlobalsRankedByScoreThenFrequency(t *testing.T) {
	var pages []string
	jsParams := map[string][]string{}
	add := func(name string, onPages int) {
		for i := 0; i < onPages; i++ {
			p := dnPage(i)
			jsParams[p] = append(jsParams[p], name)
		}
	}
	for i := 0; i < 100; i++ {
		pages = append(pages, dnPage(i))
	}
	add("zzz_site", 100) // an invented name, appears the most
	add("lang", 50)      // template class (4 points)
	add("url", 10)       // URL class (5 points)
	add("q", 1)          // reflection class (6 points), appears the least
	add("aaa_site", 2)   // an invented name

	// find a page that carries none of these names: it can only rely on the site-wide names
	bare := "https://a.example.com/bare"
	targets := BuildDOMTargets(append(pages, bare), nil, jsParams, nil)
	got := dnTarget(t, targets, bare).Params

	want := []string{"q", "url", "lang", "zzz_site", "aaa_site"}
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("the order of the site-wide names should be %v, got these first few %v", want, got[:min(len(got), 8)])
		}
	}
}

// An invented site name mined from the page scripts is not squeezed out by a site-wide high-value
// name or a built-in fall-back name
// (centerLatitude, the parameter of that first real vulnerability a user hit, is of this class).
func TestBuildDOMTargetsPageMinedSiteNamesNeverDisplaced(t *testing.T) {
	page := dnPage(0)
	var mined []string
	for i := 0; i < maxDOMParamsPerPage; i++ {
		mined = append(mined, fmt.Sprintf("centerLatitude%02d", i))
	}
	jsParams := map[string][]string{page: mined}
	// another page has a pile of high-value site-wide names
	other := dnPage(1)
	jsParams[other] = []string{"q", "url", "redirect", "next", "callback", "lang", "search"}

	targets := BuildDOMTargets([]string{page, other}, nil, jsParams, nil)
	got := dnQueryNames(dnTarget(t, targets, page))
	if len(got) != maxDOMParamsPerPage {
		t.Fatalf("it should take the full %d, got %d: %v", maxDOMParamsPerPage, len(got), got)
	}
	for i, m := range mined {
		if got[i] != m {
			t.Fatalf("place %d should be the page's own %s, got %s (%v)", i, m, got[i], got)
		}
	}
}

// Control case: when there are not many names (fewer than 12), the set of probed names is completely
// identical to before -- the page itself, the page scripts and the site-wide names are all there, the
// built-in fall-back names top it up, and the order changed but not one was added or lost.
func TestBuildDOMTargetsSmallInputsKeepTheSameSet(t *testing.T) {
	page, other := dnPage(0), dnPage(1)
	targets := BuildDOMTargets([]string{page, other},
		[]*model.InjectionPoint{dnPoint(page, "own1"), dnPoint(other, "other_own")},
		map[string][]string{page: {"mined1"}, other: {"mined_other"}}, nil)

	got := map[string]bool{}
	for _, n := range dnQueryNames(dnTarget(t, targets, page)) {
		got[n] = true
	}
	// before: own1, mined1, the site-wide names (alphabetical: mined1 mined_other other_own own1), then the fall-back names top it up to 12
	base := dedupeNames(page, []string{"own1", "mined1", "mined1", "mined_other", "other_own", "own1"}, maxDOMParamsPerPage)
	if len(base) != len(got) {
		t.Fatalf("the count changed: was %d, now %d", len(base), len(got))
	}
	for _, n := range base {
		if !got[n] {
			t.Errorf("%s used to be probed and is now gone: %v", n, got)
		}
	}
}

// The URL literals in the shared script of a real site (isale.land.example.com): 59 ?name= of them,
// cap 32, and both returnUrl and url rank after place 33, so they used to be dropped outright (and
// even if they were not, ASCII sorting would put them outside the 12), which means the DOM detection
// would never try those two redirect-class parameters. They must now fall inside the first 12.
//
// The excerpt file sits in crawler/testdata, and it is every literal taken out of the 292KB original
// by that same one rule.
func TestRealCommonJSReturnUrlAndUrlAreProbed(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "crawler", "testdata", "urlparams_common_excerpt.js"))
	if err != nil {
		t.Fatalf("the sample could not be read: %v", err)
	}
	mined := crawler.MineParamNames(string(b))
	page := "https://isale.land.example.com/iSale/Map"
	targets := BuildDOMTargets([]string{page}, nil, map[string][]string{page: mined}, nil)
	got := dnQueryNames(targets[0])

	if len(got) != maxDOMParamsPerPage {
		t.Errorf("the cap should not change: want %d, got %d", maxDOMParamsPerPage, len(got))
	}
	for _, want := range []string{"returnUrl", "url"} {
		if dnIndex(got, want) < 0 {
			t.Errorf("%s is not among the DOM detection's first %d names: %v", want, maxDOMParamsPerPage, got)
		}
	}
	// the site's own invented names still take up most of the slots (SYMap, sy_xpos and the like), they were not cleared out by the high-value names
	site := 0
	for _, n := range got {
		if strings.HasPrefix(n, "SY") || strings.HasPrefix(n, "sy_") {
			site++
		}
	}
	if site < 5 {
		t.Errorf("only %d of the site's own invented names are left, squeezed too hard: %v", site, got)
	}
}
