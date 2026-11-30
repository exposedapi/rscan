package scanner

import (
	"fmt"
	"math/rand"
	"reflect"
	"runtime"
	"sort"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// The name index of parallel DOM must match the BuildDOMTargets run after the crawl ends name
// for name: the names early detection picks are the answer to "if the ranking were the final
// ranking right now", and that equivalence is the grounds for it not testing less.

// ixEvent is one event during the crawl: either an injection point or a completed page.
type ixEvent struct {
	pt   *model.InjectionPoint
	page *crawler.DonePage
}

var ixNamePool = func() []string {
	// Some are recognised high-value names, some are names the site invented itself, and some are
	// dirty names with whitespace
	out := []string{"q", "url", "redirect", "lang", "next", "callback", "id", "page", "tab", "name",
		" q ", "", "view", "title", "email"}
	for i := 0; i < 60; i++ {
		out = append(out, fmt.Sprintf("site_%02d", i))
	}
	return out
}()

// ixStream builds a stream of events plus the matching "ground truth at crawl end"
// (points / jsParams).
//
// Page keys deliberately repeat (the same landing URL fetched from several entries), every write
// draws an increasing Seq, and the ground truth is the copy with the largest Seq and a non-empty
// Mined; the delivery order is then shuffled at random, to simulate the order of the events
// disagreeing with the order of the writes.
func ixStream(rng *rand.Rand, pages, points int) (events []ixEvent, pts []*model.InjectionPoint, js map[string][]string, keys []string) {
	var seq uint64
	js = map[string][]string{}
	jsSeq := map[string]uint64{}
	nkeys := pages
	if nkeys > 3 {
		nkeys = pages * 3 / 4 // leave room for duplicate keys
	}
	pickKey := func() string {
		k := rng.Intn(nkeys)
		if rng.Intn(5) == 0 {
			return fmt.Sprintf("https://a.example.com/p%d?x=1&y=2", k)
		}
		return fmt.Sprintf("https://a.example.com/p%d", k)
	}
	randNames := func(max int) []string {
		n := rng.Intn(max + 1)
		out := make([]string, 0, n)
		for i := 0; i < n; i++ {
			// With a touch of Zipf: the earlier names are more common
			idx := int(float64(len(ixNamePool)) * rng.Float64() * rng.Float64())
			out = append(out, ixNamePool[idx])
		}
		return out
	}
	for i := 0; i < pages; i++ {
		key := pickKey()
		mined := randNames(14)
		dp := crawlerDonePage(key, mined)
		if len(mined) > 0 {
			seq++
			dp.Seq = seq
			js[key] = mined
			jsSeq[key] = seq
		}
		events = append(events, ixEvent{page: &dp})
	}
	for i := 0; i < points; i++ {
		key := pickKey()
		pt := dnPoint(key, ixNamePool[rng.Intn(len(ixNamePool))])
		switch r := rng.Intn(20); {
		case r == 0:
			pt.Location = model.LocHeader // points of this kind do not count
		case r == 1:
			pt.Location = model.LocCookie // likewise do not count
		case r < 6:
			// Path points: in a real crawl almost every new path shape registers one (addPathPoints),
			// so their share has to be high enough. The name is an internal pseudo-name and both code
			// paths must keep it out of the name set -- without generating points of this kind, this
			// property test is completely useless against domIndex's pseudo-name basis (it was missed
			// once before).
			pt.Location = model.LocPath
			if rng.Intn(3) == 0 {
				pt.Name = model.PathAppendName
			} else {
				pt.Name = fmt.Sprintf("seg%d", rng.Intn(4))
			}
		case r == 6:
			pt.Location = model.LocBrowser // the name is a source label (window.name and the like), also a pseudo-name
			pt.Name = "window.name"
		}
		pts = append(pts, pt)
		events = append(events, ixEvent{pt: pt})
	}
	// Shuffle the delivery order (between points and pages, and among several page events for one
	// key)
	rng.Shuffle(len(events), func(i, j int) { events[i], events[j] = events[j], events[i] })
	seen := map[string]bool{}
	for _, e := range events {
		if e.page != nil && !seen[e.page.URL] {
			seen[e.page.URL] = true
			keys = append(keys, e.page.URL)
		}
		if e.pt != nil && !seen[e.pt.Base.URL] {
			seen[e.pt.Base.URL] = true
			keys = append(keys, e.pt.Base.URL)
		}
	}
	return events, pts, js, keys
}

func crawlerDonePage(url string, mined []string) crawler.DonePage {
	return crawler.DonePage{URL: url, Mined: mined}
}

// ixRefFreq recomputes, from scratch and on the same basis as BuildDOMTargets, the number of
// pages every site-wide name appears on.
func ixRefFreq(pages []string, points []*model.InjectionPoint, js map[string][]string) map[string]int {
	params := map[string]map[string]bool{}
	touch := func(raw string) string {
		key := stripFragment(raw)
		if _, ok := params[key]; !ok {
			params[key] = map[string]bool{}
		}
		return key
	}
	for _, p := range pages {
		touch(p)
	}
	for _, pt := range points {
		if pt.Location == model.LocHeader || pt.Location == model.LocCookie {
			continue
		}
		// Same as BuildDOMTargets: the key is registered first, and pseudo-names (the append/segN of
		// path points, the source label of LocBrowser) do not enter the name set. Leave this step out
		// of the reference implementation and the whole property test can no longer hold domIndex to
		// its pseudo-name basis.
		key := touch(pt.Base.URL)
		if isPseudoNameLocation(pt.Location) {
			continue
		}
		params[key][pt.Name] = true
	}
	for u := range js {
		touch(u)
	}
	freq := map[string]int{}
	for _, m := range params {
		for n := range m {
			freq[n]++
		}
	}
	counted := map[string]bool{}
	for u, names := range js {
		own := params[stripFragment(u)]
		clear(counted)
		for _, n := range names {
			if counted[n] || own[n] {
				continue
			}
			counted[n] = true
			freq[n]++
		}
	}
	return freq
}

func feedIndex(ix *domIndex, events []ixEvent, rng *rand.Rand) {
	for _, e := range events {
		if e.pt != nil {
			ix.AddPoint(e.pt)
		} else {
			ix.AddPage(*e.page)
		}
		if rng != nil && rng.Intn(7) == 0 {
			ix.Rerank() // re-rank at random points along the way: the incremental result must not depend on the rhythm of the re-ranks
		}
	}
	ix.Rerank()
}

// A random event stream (with duplicate page keys, out-of-order Seq, and names of its own
// arriving later than the script names): the names Plan gives out are equal one by one to the
// names BuildDOMTargets gives out, and the top 12 of the site-wide ranking are equal too.
func TestDOMIndexPlanMatchesBuildDOMTargets(t *testing.T) {
	for seed := int64(1); seed <= 60; seed++ {
		rng := rand.New(rand.NewSource(seed))
		events, pts, js, keys := ixStream(rng, 40+rng.Intn(120), 20+rng.Intn(200))

		ix := newDOMIndex()
		feedIndex(ix, events, rng)

		var pages []string
		for _, e := range events {
			if e.page != nil {
				pages = append(pages, e.page.URL)
			}
		}
		targets := BuildDOMTargets(pages, pts, js, nil)
		byURL := map[string]DOMTarget{}
		for _, tg := range targets {
			byURL[tg.URL] = tg
		}

		freq := ixRefFreq(pages, pts, js)
		wantTop := rankGlobalNames(freq)
		if len(wantTop) > domKeepN {
			wantTop = wantTop[:domKeepN]
		}
		if !reflect.DeepEqual(ix.Top(), append([]string(nil), wantTop...)) && !(len(wantTop) == 0 && len(ix.Top()) == 0) {
			t.Fatalf("seed %d: the top %d of the site-wide ranking differ\n got  %q\n want %q", seed, domTopN, ix.Top(), wantTop)
		}

		seenKey := map[string]bool{}
		for _, k := range keys {
			k = stripFragment(k)
			if seenKey[k] {
				continue
			}
			seenKey[k] = true
			tg, ok := byURL[k]
			if !ok {
				// A key that has only request header injection points is not a DOM target
				// (BuildDOMTargets does not count them), and the index should not hold any of its own
				// names either
				if len(ix.OwnNames(k)) != 0 {
					t.Fatalf("seed %d: BuildDOMTargets has no %s, yet the index has own names %q", seed, k, ix.OwnNames(k))
				}
				continue
			}
			got, _ := ix.Plan(k, ix.MinedOf(k))
			want := dedupeNames(tg.URL, tg.Params, maxDOMParamsPerPage)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("seed %d: the names of %s differ\n got  %q\n want %q", seed, k, got, want)
			}
			// The script names must be the copy "written last" in the ground truth
			if !reflect.DeepEqual(ix.MinedOf(k), js[k]) && !(len(ix.MinedOf(k)) == 0 && len(js[k]) == 0) {
				t.Fatalf("seed %d: the script names of %s are not the copy written last got %q want %q", seed, k, ix.MinedOf(k), js[k])
			}
		}
	}
}

// An incremental re-rank == a full ranking: this holds on every prefix of the event stream.
func TestDOMIndexIncrementalRerankEqualsFullRank(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	events, _, _, _ := ixStream(rng, 150, 300)
	ix := newDOMIndex()
	var pts []*model.InjectionPoint
	pageSeq := map[string]uint64{}
	js := map[string][]string{}
	var pages []string
	for i, e := range events {
		if e.pt != nil {
			ix.AddPoint(e.pt)
			pts = append(pts, e.pt)
		} else {
			ix.AddPage(*e.page)
			pages = append(pages, e.page.URL)
			if len(e.page.Mined) > 0 && e.page.Seq >= pageSeq[e.page.URL] {
				pageSeq[e.page.URL] = e.page.Seq
				js[e.page.URL] = e.page.Mined
			}
		}
		if i%5 != 0 {
			continue
		}
		ix.Rerank()
		want := rankGlobalNames(ixRefFreq(pages, pts, js))
		if len(want) > domKeepN {
			want = want[:domKeepN]
		}
		if len(want) == 0 && len(ix.Top()) == 0 {
			continue
		}
		if !reflect.DeepEqual(ix.Top(), want) {
			t.Fatalf("the ranking differs after event %d\n got  %q\n want %q", i, ix.Top(), want)
		}
	}
}

// The depth is sufficient: once the (names, depth) of a target have been computed at some
// moment, as long as the member set of the top depth names of the site-wide ranking has not
// changed since (and the target's own names have not changed), its names at any later moment are
// unchanged; a target with depth=0 never changes at all.
func TestDOMIndexDepthIsSufficient(t *testing.T) {
	checked, zero := 0, 0
	for seed := int64(100); seed < 140; seed++ {
		rng := rand.New(rand.NewSource(seed))
		events, _, _, keys := ixStream(rng, 120, 150)
		ix := newDOMIndex()
		half := len(events) / 2
		feedIndex(ix, events[:half], nil)

		type snap struct {
			names  []string
			depth  int
			prefix []string
			own    []string
			mined  []string
		}
		snaps := map[string]snap{}
		for _, k := range keys {
			k = stripFragment(k)
			names, d := ix.Plan(k, ix.MinedOf(k))
			top := ix.Top()
			n := d
			if n > len(top) {
				n = len(top)
			}
			snaps[k] = snap{names: names, depth: d,
				prefix: append([]string(nil), top[:n]...),
				own:    ix.OwnNames(k), mined: ix.MinedOf(k)}
		}
		feedIndex(ix, events[half:], nil)
		for k, s := range snaps {
			if !reflect.DeepEqual(ix.OwnNames(k), s.own) || !reflect.DeepEqual(ix.MinedOf(k), s.mined) {
				continue // the target's own names changed: the depth only promises "the site-wide ranking has no effect", and this case belongs to the wrap-up stage's re-check
			}
			now, _ := ix.Plan(k, ix.MinedOf(k))
			same := func() bool {
				top := ix.Top()
				if s.depth == 0 {
					return true
				}
				if len(top) < s.depth && len(s.prefix) < s.depth {
					return reflect.DeepEqual(append([]string(nil), top...), s.prefix) || sameSet(top, s.prefix)
				}
				if len(top) < s.depth {
					return false
				}
				return sameSet(top[:s.depth], s.prefix)
			}()
			if !same {
				continue // the prefix changed, so the depth promises nothing
			}
			checked++
			if s.depth == 0 {
				zero++
			}
			if !sameSet(now, s.names) {
				t.Fatalf("seed %d: the prefix of %s at depth %d did not change, yet its names did\n before %q\n after  %q", seed, k, s.depth, s.names, now)
			}
		}
	}
	if checked < 200 || zero == 0 {
		t.Fatalf("too few samples, the test is meaningless: checked=%d zero=%d", checked, zero)
	}
}

func sameSet(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return reflect.DeepEqual(x, y)
}

// The concrete values of the depth: its own names fill all 12 -> 0; otherwise it is the
// site-wide rank that fills the last empty slot.
func TestDOMIndexDepthValues(t *testing.T) {
	ix := newDOMIndex()
	// Build a site-wide ranking with 14 names: n00 the most, n13 the fewest
	for i := 0; i < 14; i++ {
		for j := 0; j <= 14-i; j++ {
			ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/p%d_%d", i, j), Mined: []string{fmt.Sprintf("n%02d", i)}, Seq: 1})
		}
	}
	ix.Rerank()
	if len(ix.Top()) != 14 || ix.Top()[0] != "n00" {
		t.Fatalf("the ranking is wrong: %q", ix.Top())
	}
	key := "https://h.test/target"

	_, d := ix.Plan(key, nil)
	if d != domTopN {
		t.Errorf("with nothing at all all 12 slots have to be filled, so it depends on the top 12: %d", d)
	}
	short := newDOMIndex()
	short.AddPage(crawler.DonePage{URL: "https://h.test/only", Mined: []string{"a", "b", "c"}, Seq: 1})
	short.Rerank()
	if _, d := short.Plan(key, nil); d != domKeepN {
		t.Errorf("when the ranking is shorter than the empty slots it depends on the whole ranking: %d", d)
	}
	_, d = ix.Plan(key, []string{"n00", "n01", "m1"}) // 3 of its own, 2 of them sharing a name with the ranking: 9 names not its own have to be topped up
	if d != 11 {
		t.Errorf("3 of its own (2 sharing a name with the top two of the ranking) should depend on the top 11: %d", d)
	}
	own12 := []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12"}
	names, d := ix.Plan(key, own12)
	if d != 0 || !reflect.DeepEqual(names, own12) {
		t.Errorf("names of its own filling all 12 should give depth 0 and nothing but its own names: d=%d %q", d, names)
	}
	// What the URL query string carries itself counts too
	_, d = ix.Plan("https://h.test/t?a1=1&a2=1&a3=1&a4=1&a5=1&a6=1", own12[6:])
	if d != 0 {
		t.Errorf("what the URL carries itself + the script names filling all 12 should give depth 0: %d", d)
	}
}

// The settlement gate: released only when the prefix members have not changed and have stayed so
// for long enough; depth 0 is always released; not released without enough warm-up.
func TestDOMIndexSettledGate(t *testing.T) {
	g := GateParams{Warmup: 5, Stable: 10}
	ix := newDOMIndex()
	if !ix.Settled(g, 0) {
		t.Fatal("depth 0 is always released")
	}
	if ix.Settled(g, 3) {
		t.Fatal("should not be released without enough warm-up")
	}
	for i := 0; i < 12; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/%d", i), Mined: []string{"alpha", "beta", "gamma"}, Seq: uint64(i + 1)})
	}
	ix.Rerank()
	// The top 3 only take shape on the 12th page
	if ix.Settled(g, 3) {
		t.Fatal("should not be released right after a change")
	}
	for i := 12; i < 12+10; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/%d", i)})
	}
	ix.Rerank()
	if !ix.Settled(g, 3) {
		t.Fatal("unchanged for 10 pages should be released")
	}
	// A new name squeezing into the top 4 (the member set changed) does not affect the settlement of
	// the top 3, but the top 4 have to wait again
	for i := 0; i < 20; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/z%d", i), Mined: []string{"delta"}, Seq: uint64(100 + i)})
	}
	ix.Rerank()
	if ix.Settled(g, 4) {
		t.Fatal("the top 4 just changed, should not be released")
	}
}

// Overwriting a duplicate page key: only the one written later (the larger Seq) counts; an
// older write that arrives late does not overwrite.
func TestDOMIndexSeqLastWriterWins(t *testing.T) {
	ix := newDOMIndex()
	k := "https://h.test/p"
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"new1", "new2"}, Seq: 9})
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"old1"}, Seq: 3}) // an older write arriving late
	ix.Rerank()
	if got := ix.MinedOf(k); !reflect.DeepEqual(got, []string{"new1", "new2"}) {
		t.Fatalf("an older Seq should not overwrite: %q", got)
	}
	if f := ix.freq("old1"); f != 0 {
		t.Fatalf("an older write should not be counted: %d", f)
	}
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"newer"}, Seq: 12})
	ix.Rerank()
	if ix.freq("new1") != 0 || ix.freq("newer") != 1 {
		t.Fatalf("the counts of the overwritten names should be deducted: new1=%d newer=%d", ix.freq("new1"), ix.freq("newer"))
	}
	// An event with an empty Mined does not overwrite
	ix.AddPage(crawler.DonePage{URL: k, Seq: 20})
	if got := ix.MinedOf(k); !reflect.DeepEqual(got, []string{"newer"}) {
		t.Fatalf("an empty event should not overwrite: %q", got)
	}
}

// Memory: at a scale of 20 thousand pages / 100 thousand injection points / 3 thousand names, the
// index stays resident in no more than 40 MB.
func TestDOMIndexMemoryAtScale(t *testing.T) {
	if testing.Short() {
		// Building something of this scale takes a few hundred milliseconds; it runs in short mode
		// too, because it is the only evidence for the memory guardrail.
	}
	names := make([]string, 3000)
	for i := range names {
		names[i] = fmt.Sprintf("param_%04d", i)
	}
	// The events are built first (so they do not count towards the index's memory), then the heap is
	// measured before and after building the index.
	rng := rand.New(rand.NewSource(1))
	pages := make([]crawler.DonePage, 20000)
	for i := range pages {
		m := make([]string, 5+rng.Intn(10))
		for j := range m {
			m[j] = names[rng.Intn(len(names))]
		}
		pages[i] = crawler.DonePage{URL: fmt.Sprintf("https://scale.example.com/page/%d/index.html", i), Mined: m, Seq: uint64(i + 1)}
	}
	points := make([]*model.InjectionPoint, 100000)
	for i := range points {
		points[i] = dnPoint(fmt.Sprintf("https://scale.example.com/page/%d/index.html", rng.Intn(len(pages))), names[rng.Intn(len(names))])
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	ix := newDOMIndex()
	for _, p := range points {
		ix.AddPoint(p)
	}
	for _, p := range pages {
		ix.AddPage(p)
	}
	ix.Rerank()
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("index heap growth %.1f MB (pages %d, keys %d, names %d)", float64(grown)/(1<<20), ix.Pages(), len(ix.own), len(ix.ownCnt))
	if grown > 40<<20 {
		t.Fatalf("index heap growth %.1f MB exceeds 40 MB", float64(grown)/(1<<20))
	}
	runtime.KeepAlive(ix)
	runtime.KeepAlive(pages)
	runtime.KeepAlive(points)
}
