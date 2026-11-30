package scanner

import (
	"bufio"
	"context"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/model"
)

// Replay test: the "crawl event streams" of a real site (two scans of a portal) and of
// generated sites are fed to the real parallel DOM code (the index, the gate, the regret
// governor, early detection, carrying rounds on, topping up gaps in the wrap-up stage); the
// number of browser visits is counted and compared with the default flow.
//
// The browser is fake (it only counts visits) and the scheduling is driven synchronously step
// by step (released -> finished at once), which amounts to "unlimited compute on the DOM
// side": this is an upper bound on the extra cost of early detection -- in reality the DOM
// side is slower, fewer pages are released, and the extra cost is smaller too.
//
// The data comes from testdata/replay: two real crawl event streams (one per line: P page /
// Q injection point), with the names mined from a page's scripts substituted by the name
// lists mined from four real bundles (one taken per host), plus the injection-point sequences
// of the largest few hosts across three scans. The visit count is reckoned as "the first
// round + topping up + messages + query string batches", excluding prototype-chain pollution
// probes (a fixed 6 per page, the same in both flows).

type rEv struct {
	page  bool
	key   string
	name  string   // injection point: the parameter name
	mined []string // page: the names mined from the scripts
}

func loadBundles(t *testing.T) [][]string {
	b, err := os.ReadFile("testdata/replay/bundles.tsv")
	if err != nil {
		t.Fatal(err)
	}
	var out [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		out = append(out, strings.Split(line, "\t"))
	}
	return out
}

func hashPick(s string, n int) int {
	h := fnv.New32a()
	h.Write([]byte(s))
	return int(h.Sum32()) % n
}

func loadEvents(t *testing.T, name string, bundles [][]string) []rEv {
	f, err := os.Open("testdata/replay/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var evs []rEv
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		if len(p) != 3 {
			continue
		}
		// When the crawler registers a page event it has already stripped the fragment from the URL
		// (stripFragmentURL); the recorded data still carries it, so the same handling is applied
		// here
		p[1] = stripFragment(p[1])
		if p[0] == "Q" {
			evs = append(evs, rEv{key: p[1], name: p[2]})
			continue
		}
		k, _ := strconv.Atoi(p[2])
		host := strings.SplitN(p[1], "/", 2)[0]
		var mined []string
		if k > 0 {
			b := bundles[hashPick(host, len(bundles))]
			mined = b[:min(k, len(b))]
		}
		evs = append(evs, rEv{page: true, key: p[1], mined: mined})
	}
	return evs
}

// loadHostSlices reads the injection-point sequence of each host, treats every target URL as
// a "page with no scripts", and completes it when its first injection point appears (real name
// dynamics + a synthetic page structure; every page depends on the ranking, the worst case).
func loadHostSlices(t *testing.T, name string) map[string][]rEv {
	f, err := os.Open("testdata/replay/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	byHost := map[string][]rEv{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		if len(p) != 2 {
			continue
		}
		host := strings.SplitN(p[0], "/", 2)[0]
		byHost[host] = append(byHost[host], rEv{key: p[0], name: p[1]})
		if !seen[p[0]] {
			seen[p[0]] = true
			byHost[host] = append(byHost[host], rEv{page: true, key: p[0]})
		}
	}
	return byHost
}

type replayResult struct {
	pages, targets   int
	early            int
	indep, dep       int
	offLoads         int
	onLoads          int
	finalDelta       int
	finalSkipped     int
	finalFresh       int
	latched, dropped bool
}

func (r replayResult) extraPct() float64 {
	return 100 * float64(r.onLoads-r.offLoads) / math.Max(1, float64(r.offLoads))
}

func (r replayResult) earlyPct() float64 {
	return 100 * float64(r.early) / math.Max(1, float64(r.pages))
}

func (r replayResult) String() string {
	return fmt.Sprintf("early %4d/%4d pages (%.0f%%; independent %d dependent %d) | visits default %6d parallel %6d more %+.2f%% | topped up %d skipped %d whole page %d | regret governor %v",
		r.early, r.pages, r.earlyPct(), r.indep, r.dep, r.offLoads, r.onLoads, r.extraPct(), r.finalDelta, r.finalSkipped, r.finalFresh, r.latched)
}

// countLoads counts the visits the fake browser received that belong to "the first round /
// topping up / messages / the query string" (excluding pollution probes and payload
// confirmations).
func countLoads(f *fakeDOM) int {
	n := 0
	for _, c := range f.callLog() {
		if c.Kind == "confirm" || strings.Contains(c.URL, "__rscanPP__") {
			continue
		}
		n++
	}
	return n
}

// replay drives parallel DOM once through the event stream, then compares it with the default
// flow.
func replay(t *testing.T, evs []rEv, gate GateParams, tune func(*DOMStreamOptions)) replayResult {
	t.Helper()
	feed := &fakeFeed{}
	f := newFakeDOM()
	s := newTestScanner(f)
	var clock int64
	opt := DOMStreamOptions{
		Pool: 4, Concurrency: 10, CrawlUsesBrowser: true, Feed: feed.Feed,
		Gate: gate,
		Now:  func() time.Time { return time.Unix(2_000_000+clock, 0) },
	}
	if tune != nil {
		tune(&opt)
	}
	d := s.newDOMStream(context.Background(), opt)
	d.noWorkers = true // driven synchronously, no background goroutines

	var res replayResult
	pageKeys := map[string]bool{}
	drain := func() {
		for {
			w, ok := d.pick()
			if !ok {
				return
			}
			d.runWork(w)
		}
	}
	for _, e := range evs {
		if !e.page {
			feed.point(e.key, e.name)
			continue
		}
		pageKeys[e.key] = true
		feed.page(e.key, e.mined, nil)
		clock += 3 // the regret governor checks at most once every 2 seconds: letting the clock advance 3 seconds per page event amounts to checking on every page
		d.absorb()
		drain()
	}
	d.absorb()
	o1 := d.Stats() // the number of pages tested early during the crawl (the overlap)
	d.CrawlEnded()
	drain()
	d.Stop()
	targets := feed.finalTargets()
	st := s.ScanDOMResume(context.Background(), targets, d)

	res.pages, res.targets = len(pageKeys), len(targets)
	res.early, res.indep, res.dep = int(o1.EarlyPages), int(o1.EarlyIndep), int(o1.EarlyDep)
	res.onLoads = countLoads(f)
	res.finalDelta, res.finalSkipped, res.finalFresh = int(st.FinalDelta), int(st.FinalSkipped), int(st.FinalFresh)
	res.latched = o1.Latched
	res.dropped = st.QueueDropped > 0

	g := newFakeDOM()
	gs := newTestScanner(g)
	gs.ScanDOM(context.Background(), targets)
	res.offLoads = countLoads(g)
	// The (page, location, name) triples the parallel flow probed must be a superset of the
	// default flow's
	if miss := diffKeys(g.probed(), f.probed()); len(miss) > 0 {
		t.Errorf("the probe set is missing %d items, e.g. %v", len(miss), miss[:min(3, len(miss))])
	}
	return res
}

// The two event streams from the real site (a portal): early detection covers about half the
// pages, while the total number of visits barely changes.
func TestReplayRealStreams(t *testing.T) {
	bundles := loadBundles(t)
	for _, c := range []struct {
		file      string
		minEarly  float64
		maxExtraP float64
	}{
		// live2: late in the crawl the site-wide parameter-name ranking is still drifting, so almost
		// every dependent page tested early needs one more fragment probe at the exact position (the
		// reserve list no longer counts as coverage, see fragCovered): measured at +2.73%. Under the
		// old rule (the reserve list counting as coverage) it was +0.0x%; what the cost buys is the
		// coverage guarantee that "a page which reads only the fragment prefix is not missed either".
		// live.ev has a stable ranking, cost +0.29%.
		{"live2.ev.tsv", 50, 3.0},
		{"live.ev.tsv", 45, 0.5},
	} {
		t.Run(c.file, func(t *testing.T) {
			evs := loadEvents(t, c.file, bundles)
			r := replay(t, evs, DefaultGate, nil)
			t.Logf("%s: %s", c.file, r)
			if r.earlyPct() < c.minEarly {
				t.Errorf("the pages detected early should be no fewer than %.0f%%: %.1f%%", c.minEarly, r.earlyPct())
			}
			if r.extraPct() > c.maxExtraP {
				t.Errorf("the extra browser visits should be no more than %.1f%%: %.2f%%", c.maxExtraP, r.extraPct())
			}
			if r.onLoads < r.offLoads {
				t.Errorf("the parallel flow should not visit less than the default flow (that would mean testing less): %d < %d", r.onLoads, r.offLoads)
			}
		})
	}
}

// Single-host slices: every target is a page that depends on the site-wide ranking (it has no
// script names to make up the numbers), the worst case.
// Under the default gate (warm-up 60 pages + 150 pages stable) the extra visits must be
// bounded (no more than 1%); lowering the gate to 30/60 is only a stress observation: record
// the numbers, check that the probe set is still a superset, and enforce no threshold
// (lowering the gate is exactly trading extra visits for an earlier start).
func TestReplaySingleHostDependentOnly(t *testing.T) {
	stress := GateParams{Warmup: 30, Stable: 60}
	for _, name := range []string{"host_live.tsv", "host_live2.tsv", "host_live3.tsv"} {
		hosts := loadHostSlices(t, name)
		var hs []string
		for h := range hosts {
			hs = append(hs, h)
		}
		sort.Strings(hs)
		for _, h := range hs {
			r := replay(t, hosts[h], DefaultGate, nil)
			t.Logf("%s %s (default gate): %s", name, h, r)
			if r.extraPct() > 1.0 {
				t.Errorf("%s %s (default gate): extra visits %.2f%% exceed 1%%", name, h, r.extraPct())
			}
			rs := replay(t, hosts[h], stress, nil)
			t.Logf("%s %s (stress: gate 30/60): %s", name, h, rs)
		}
	}
}

// ---- generated sites ----

type lateHV struct {
	name string
	at   float64 // first appears when the crawl has reached this fraction
	on   int     // how many endpoints (forms) carry it once it has appeared
}

type siteSpec struct {
	name        string
	pages       int
	levelFrac   []float64
	templates   int
	bundleFrac  float64
	bundle      []string
	siteNames   int
	zipfS       float64
	hvEarly     []string
	late        []lateHV
	queryFrac   float64
	formsPerTpl int
}

type rngT struct{ state uint64 }

func newRand(seed int64) *rngT {
	return &rngT{state: uint64(seed)*6364136223846793005 + 1442695040888963407}
}

func (r *rngT) next() uint64 {
	r.state = r.state*6364136223846793005 + 1442695040888963407
	x := r.state
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	return x
}
func (r *rngT) Float64() float64 { return float64(r.next()>>11) / float64(1<<53) }
func (r *rngT) Intn(n int) int   { return int(r.next() % uint64(n)) }

func genEvents(sp siteSpec, seed int64) []rEv {
	rng := newRand(seed)
	names := make([]string, sp.siteNames)
	for i := range names {
		names[i] = fmt.Sprintf("fld%04d", i)
	}
	zipf := func() string {
		if sp.siteNames == 0 {
			return "x"
		}
		u := rng.Float64()
		k := int(math.Pow(float64(sp.siteNames), u)) - 1
		if sp.zipfS > 0 {
			k = int(float64(sp.siteNames) * math.Pow(u, sp.zipfS))
		}
		k = max(0, min(k, sp.siteNames-1))
		return names[k]
	}
	pick := func() string {
		if len(sp.hvEarly) > 0 && rng.Intn(4) == 0 {
			return sp.hvEarly[rng.Intn(len(sp.hvEarly))]
		}
		return zipf()
	}
	type pg struct {
		key, tplKey string
		level       int
		q, mined    []string
	}
	var pgs []pg
	total := 0
	for lv, fr := range sp.levelFrac {
		n := int(math.Round(fr * float64(sp.pages)))
		if lv == len(sp.levelFrac)-1 {
			n = sp.pages - total
		}
		for i := 0; i < n; i++ {
			tpl := rng.Intn(sp.templates)
			p := pg{level: lv, tplKey: fmt.Sprintf("http://s.test/t%03d", tpl)}
			p.key = fmt.Sprintf("http://s.test/t%03d/p%05d", tpl, total+i)
			if rng.Float64() < sp.queryFrac {
				for k := 1 + rng.Intn(2); k > 0; k-- {
					p.q = append(p.q, pick())
				}
				p.key += "?" + strings.Join(p.q, "=1&") + "=1"
			}
			if rng.Float64() < sp.bundleFrac {
				p.mined = sp.bundle
			}
			pgs = append(pgs, p)
		}
		total += n
	}
	var evs []rEv
	lateDone := make([]bool, len(sp.late))
	tplSeen := map[string]bool{}
	pageIdx, lvStart := 0, 0
	for lv := range sp.levelFrac {
		lvEnd := lvStart
		for lvEnd < len(pgs) && pgs[lvEnd].level == lv {
			lvEnd++
		}
		for i := lvStart; i < lvEnd; i++ {
			for _, n := range pgs[i].q {
				evs = append(evs, rEv{key: pgs[i].tplKey, name: n})
			}
		}
		for i := lvStart; i < lvEnd; i++ {
			p := pgs[i]
			pageIdx++
			if !tplSeen[p.tplKey] {
				tplSeen[p.tplKey] = true
				for f := 0; f < sp.formsPerTpl; f++ {
					for k := 1 + rng.Intn(3); k > 0; k-- {
						evs = append(evs, rEv{key: p.tplKey, name: pick()})
					}
				}
				evs = append(evs, rEv{key: p.tplKey, name: model.PathAppendName})
			}
			for li, lh := range sp.late {
				if !lateDone[li] && float64(pageIdx) >= lh.at*float64(sp.pages) {
					lateDone[li] = true
					for k := 0; k < lh.on; k++ {
						evs = append(evs, rEv{key: fmt.Sprintf("http://s.test/t%03d", rng.Intn(sp.templates)), name: lh.name})
					}
				}
			}
			evs = append(evs, rEv{page: true, key: p.key, mined: p.mined})
		}
		lvStart = lvEnd
	}
	return evs
}

var junkBundle = []string{"s", "n", "o", "U", "C", "B", "e", "a", "t", "h", "u", "fe", "F", "G", "w", "V", "E", "m", "_", "r", "i", "p",
	"apiKey", "domain", "id", "crop", "title", "titleTemplate", "templateParams", "set-cookie", "X-Sentry-Rate-Limits", "Retry-After"}

func genScenarios() []siteSpec {
	lf := []float64{0.001, 0.02, 0.979}
	base := siteSpec{pages: 3000, levelFrac: lf, templates: 200, siteNames: 300, zipfS: 3, queryFrac: 0.3, formsPerTpl: 2,
		hvEarly: []string{"q", "search", "url", "redirect", "lang", "tab", "page", "returnUrl"}}
	mk := func(name string, f func(*siteSpec)) siteSpec { s := base; s.name = name; f(&s); return s }
	return []siteSpec{
		mk("S1 template-based site, six tenths of the pages share a script, the high-value names are all early", func(s *siteSpec) { s.bundleFrac = 0.6; s.bundle = junkBundle }),
		mk("S2 same as S1, three high-value names appear only at 30%/60%/90%", func(s *siteSpec) {
			s.bundleFrac = 0.6
			s.bundle = junkBundle
			s.late = []lateHV{{"callback", 0.3, 3}, {"msg", 0.6, 3}, {"jumpUrl", 0.9, 2}}
		}),
		mk("S3 many names the site invents itself (3000 of them, few repeats), no scripts", func(s *siteSpec) { s.siteNames = 3000; s.zipfS = 1.2; s.hvEarly = []string{"q", "url"} }),
		mk("S4 mostly forms, no scripts, 300 names it invents itself, the high-value names are early", func(s *siteSpec) { s.bundleFrac = 0 }),
		mk("S5 mostly forms, no scripts, one high-value name appears every 8%", func(s *siteSpec) {
			s.bundleFrac = 0
			s.hvEarly = []string{"q"}
			s.late = []lateHV{{"search", 0.08, 2}, {"url", 0.16, 2}, {"redirect", 0.24, 2}, {"next", 0.32, 2}, {"lang", 0.4, 2},
				{"tab", 0.48, 2}, {"page", 0.56, 2}, {"title", 0.64, 2}, {"msg", 0.72, 2}, {"callback", 0.8, 2}, {"jumpUrl", 0.88, 2}, {"name", 0.96, 2}}
		}),
		mk("S5b same as S5, but the late names are suffix-style (not in the static list)", func(s *siteSpec) {
			s.bundleFrac = 0
			s.hvEarly = []string{"q"}
			s.late = []lateHV{{"jumpUrl", 0.08, 2}, {"backUrl", 0.16, 2}, {"imgUrl", 0.24, 2}, {"postUrl", 0.32, 2}, {"nextLink", 0.4, 2}, {"fooRedirect", 0.48, 2}, {"cbUrl", 0.56, 2}}
		}),
		mk("S6 small site, 40 pages", func(s *siteSpec) { s.pages = 40; s.templates = 12; s.bundleFrac = 0.5; s.bundle = junkBundle }),
		mk("S7 a script-heavy single-page app, nine tenths of the pages carry a script", func(s *siteSpec) { s.bundleFrac = 0.9; s.bundle = junkBundle }),
	}
}

// The worst case on the generated sites: extra visits of no more than 4% (over 5% is an
// outright failure).
func TestReplayGeneratedSites(t *testing.T) {
	var mu sync.Mutex
	worst := 0.0
	for _, sp := range genScenarios() {
		t.Run(sp.name, func(t *testing.T) {
			r := replay(t, genEvents(sp, 11), DefaultGate, nil)
			t.Logf("%s: %s", sp.name, r)
			mu.Lock()
			worst = math.Max(worst, r.extraPct())
			mu.Unlock()
			if r.extraPct() > 4 {
				t.Errorf("extra visits %.2f%% exceed 4%%", r.extraPct())
			}
			if r.extraPct() > 5 {
				t.Fatalf("extra visits %.2f%% exceed the hard cap of 5%%", r.extraPct())
			}
			if r.onLoads < r.offLoads {
				t.Errorf("the parallel flow should not visit less than the default: %d < %d", r.onLoads, r.offLoads)
			}
		})
	}
	t.Logf("the worst extra visits across the generated sites: %.2f%%", worst)
}

// An event stream with out-of-order Seq / duplicate page keys: the index still agrees with
// BuildDOMTargets (that is covered in domstream_index_test.go); here we verify that the whole
// pipeline still covers everything on such a stream (the probe set is a superset of the
// default flow's).
func TestReplayDuplicateKeysAndOutOfOrderSeq(t *testing.T) {
	rng := newRand(5)
	var evs []rEv
	for i := 0; i < 400; i++ {
		key := fmt.Sprintf("http://dup.test/p%d", rng.Intn(120)) // a great many duplicate page keys
		var mined []string
		for k := rng.Intn(14); k > 0; k-- {
			mined = append(mined, fmt.Sprintf("n%02d", rng.Intn(40)))
		}
		if rng.Intn(3) == 0 {
			evs = append(evs, rEv{key: key, name: fmt.Sprintf("n%02d", rng.Intn(40))})
		}
		evs = append(evs, rEv{page: true, key: key, mined: mined})
	}
	r := replay(t, evs, GateParams{Warmup: 20, Stable: 30}, nil)
	t.Logf("duplicate keys: %s", r)
	if r.onLoads < r.offLoads {
		t.Errorf("the parallel flow should not visit less than the default: %d < %d", r.onLoads, r.offLoads)
	}
}
