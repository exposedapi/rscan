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

// 并行 DOM 的名字索引必须和抓取结束后的 BuildDOMTargets 逐名一致:
// 提前检测挑的名字是"如果排名此刻就是最终排名"的答案, 这个等价是它不少测的根据。

// ixEvent 是抓取过程中的一条事件: 要么一个注入点, 要么一个完成页面。
type ixEvent struct {
	pt   *model.InjectionPoint
	page *crawler.DonePage
}

var ixNamePool = func() []string {
	// 一部分是认得出的高价值名字, 一部分是站点自造名字, 还有带空白的脏名字
	out := []string{"q", "url", "redirect", "lang", "next", "callback", "id", "page", "tab", "name",
		" q ", "", "view", "title", "email"}
	for i := 0; i < 60; i++ {
		out = append(out, fmt.Sprintf("site_%02d", i))
	}
	return out
}()

// ixStream 造一串事件和对应的"抓取结束时的真相"(points / jsParams)。
//
// 页面键故意会重复 (同一个落点被多个入口抓到), 每次写入领一个递增 Seq,
// 真相是 Seq 最大且 Mined 非空的那一份; 投递顺序再随机打乱, 模拟事件先后与写入先后不一致。
func ixStream(rng *rand.Rand, pages, points int) (events []ixEvent, pts []*model.InjectionPoint, js map[string][]string, keys []string) {
	var seq uint64
	js = map[string][]string{}
	jsSeq := map[string]uint64{}
	nkeys := pages
	if nkeys > 3 {
		nkeys = pages * 3 / 4 // 留出重复键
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
			// 带点 Zipf 味: 前面的名字更常见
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
			pt.Location = model.LocHeader // 这类点不算
		case r == 1:
			pt.Location = model.LocCookie // 同样不算
		case r < 6:
			// 路径点: 真实抓取里几乎每个新路径形状都登记一份 (addPathPoints), 所以比例要够高。
			// 名字是内部伪名, 两条路径都必须把它排除在名字集合之外 —— 不生成这类点的话,
			// 这个属性测试对 domIndex 的伪名口径完全失效 (曾经漏过一次)。
			pt.Location = model.LocPath
			if rng.Intn(3) == 0 {
				pt.Name = model.PathAppendName
			} else {
				pt.Name = fmt.Sprintf("seg%d", rng.Intn(4))
			}
		case r == 6:
			pt.Location = model.LocBrowser // 名字是来源标签 (window.name 之类), 同样是伪名
			pt.Name = "window.name"
		}
		pts = append(pts, pt)
		events = append(events, ixEvent{pt: pt})
	}
	// 打乱投递顺序 (点和页面之间、同键多个页面事件之间)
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

// ixRefFreq 按 BuildDOMTargets 的口径从头算一遍全站名字出现页数。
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
		// 和 BuildDOMTargets 一样: 键先登记, 伪名 (路径点的 append/segN, LocBrowser 的来源标签)
		// 不进名字集合。参照实现漏掉这一道, 整个属性测试就守不住 domIndex 的伪名口径。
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
			ix.Rerank() // 随机地中途重排: 增量结果不能依赖重排的节奏
		}
	}
	ix.Rerank()
}

// 随机事件流 (含重复页面键、乱序 Seq、自带名字晚于脚本名字到达): Plan 给出的名字
// 与 BuildDOMTargets 给出的名字逐个相等, 全站排名前 12 也相等。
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
			t.Fatalf("seed %d: 全站排名前 %d 不一致\n got  %q\n want %q", seed, domTopN, ix.Top(), wantTop)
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
				// 只有请求头类注入点的键不是 DOM 目标 (BuildDOMTargets 不算它们), 索引里也不该有它的自带名字
				if len(ix.OwnNames(k)) != 0 {
					t.Fatalf("seed %d: BuildDOMTargets 没有 %s, 索引却有自带名字 %q", seed, k, ix.OwnNames(k))
				}
				continue
			}
			got, _ := ix.Plan(k, ix.MinedOf(k))
			want := dedupeNames(tg.URL, tg.Params, maxDOMParamsPerPage)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("seed %d: %s 的名字不一致\n got  %q\n want %q", seed, k, got, want)
			}
			// 脚本名字必须是真相里"最后写入"的那一份
			if !reflect.DeepEqual(ix.MinedOf(k), js[k]) && !(len(ix.MinedOf(k)) == 0 && len(js[k]) == 0) {
				t.Fatalf("seed %d: %s 的脚本名字不是最后写入的那份 got %q want %q", seed, k, ix.MinedOf(k), js[k])
			}
		}
	}
}

// 增量重排 == 全量排名: 在事件流的每个前缀上都成立。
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
			t.Fatalf("第 %d 个事件之后排名不一致\n got  %q\n want %q", i, ix.Top(), want)
		}
	}
}

// 深度够用: 一个目标在某一刻的 (名字, 深度) 算出来之后, 只要全站排名前 depth 名的成员集合
// 之后没有变过 (且该目标自己的名字没变), 它在任何后来时刻的名字都不变; depth=0 的则永远不变。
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
				continue // 目标自己的名字变了: 深度只承诺"全站排名不影响", 这种情况归收尾阶段补测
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
				continue // 前缀变了, 深度没有承诺
			}
			checked++
			if s.depth == 0 {
				zero++
			}
			if !sameSet(now, s.names) {
				t.Fatalf("seed %d: %s 深度 %d 的前缀没变, 名字却变了\n before %q\n after  %q", seed, k, s.depth, s.names, now)
			}
		}
	}
	if checked < 200 || zero == 0 {
		t.Fatalf("样本太少, 测试没有意义: checked=%d zero=%d", checked, zero)
	}
}

func sameSet(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return reflect.DeepEqual(x, y)
}

// 深度的具体取值: 自带名字凑满 12 个 → 0; 否则是补满最后一个空位的全站名次。
func TestDOMIndexDepthValues(t *testing.T) {
	ix := newDOMIndex()
	// 造一个有 14 个名字的全站排名: n00 最多, n13 最少
	for i := 0; i < 14; i++ {
		for j := 0; j <= 14-i; j++ {
			ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/p%d_%d", i, j), Mined: []string{fmt.Sprintf("n%02d", i)}, Seq: 1})
		}
	}
	ix.Rerank()
	if len(ix.Top()) != 14 || ix.Top()[0] != "n00" {
		t.Fatalf("排名不对: %q", ix.Top())
	}
	key := "https://h.test/target"

	_, d := ix.Plan(key, nil)
	if d != domTopN {
		t.Errorf("什么都没有时需要补满 12 个槽位, 依赖前 12 名: %d", d)
	}
	short := newDOMIndex()
	short.AddPage(crawler.DonePage{URL: "https://h.test/only", Mined: []string{"a", "b", "c"}, Seq: 1})
	short.Rerank()
	if _, d := short.Plan(key, nil); d != domKeepN {
		t.Errorf("排名比空位还短时依赖整份排名: %d", d)
	}
	_, d = ix.Plan(key, []string{"n00", "n01", "m1"}) // 3 个自有, 2 个与排名重名: 要补 9 个非自有
	if d != 11 {
		t.Errorf("自有 3 个 (2 个与排名前两名重名) 应当依赖前 11 名: %d", d)
	}
	own12 := []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12"}
	names, d := ix.Plan(key, own12)
	if d != 0 || !reflect.DeepEqual(names, own12) {
		t.Errorf("自有名字凑满 12 个应当深度 0 且全是自有名字: d=%d %q", d, names)
	}
	// URL 查询串自带的也算
	_, d = ix.Plan("https://h.test/t?a1=1&a2=1&a3=1&a4=1&a5=1&a6=1", own12[6:])
	if d != 0 {
		t.Errorf("URL 自带 + 脚本名字凑满 12 个应当深度 0: %d", d)
	}
}

// 结算闸门: 前缀成员没变且够久才放行; 深度 0 永远放行; 预热不足不放行。
func TestDOMIndexSettledGate(t *testing.T) {
	g := GateParams{Warmup: 5, Stable: 10}
	ix := newDOMIndex()
	if !ix.Settled(g, 0) {
		t.Fatal("深度 0 永远放行")
	}
	if ix.Settled(g, 3) {
		t.Fatal("预热不足不该放行")
	}
	for i := 0; i < 12; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/%d", i), Mined: []string{"alpha", "beta", "gamma"}, Seq: uint64(i + 1)})
	}
	ix.Rerank()
	// 前 3 名在第 12 个页面上才成形
	if ix.Settled(g, 3) {
		t.Fatal("刚变动过不该放行")
	}
	for i := 12; i < 12+10; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/%d", i)})
	}
	ix.Rerank()
	if !ix.Settled(g, 3) {
		t.Fatal("10 个页面没变应当放行")
	}
	// 新名字挤进前 4 名 (成员集合变了) 不影响前 3 名的结算, 但前 4 名要重新等
	for i := 0; i < 20; i++ {
		ix.AddPage(crawler.DonePage{URL: fmt.Sprintf("https://h.test/z%d", i), Mined: []string{"delta"}, Seq: uint64(100 + i)})
	}
	ix.Rerank()
	if ix.Settled(g, 4) {
		t.Fatal("前 4 名刚变过不该放行")
	}
}

// 重复页面键覆盖: 后写入的(Seq 大的)才算; 先到的旧事件晚到不覆盖。
func TestDOMIndexSeqLastWriterWins(t *testing.T) {
	ix := newDOMIndex()
	k := "https://h.test/p"
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"new1", "new2"}, Seq: 9})
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"old1"}, Seq: 3}) // 晚到的旧写入
	ix.Rerank()
	if got := ix.MinedOf(k); !reflect.DeepEqual(got, []string{"new1", "new2"}) {
		t.Fatalf("旧 Seq 不该覆盖: %q", got)
	}
	if f := ix.freq("old1"); f != 0 {
		t.Fatalf("旧写入不该计数: %d", f)
	}
	ix.AddPage(crawler.DonePage{URL: k, Mined: []string{"newer"}, Seq: 12})
	ix.Rerank()
	if ix.freq("new1") != 0 || ix.freq("newer") != 1 {
		t.Fatalf("被覆盖的名字应当扣掉计数: new1=%d newer=%d", ix.freq("new1"), ix.freq("newer"))
	}
	// 空 Mined 的事件不覆盖
	ix.AddPage(crawler.DonePage{URL: k, Seq: 20})
	if got := ix.MinedOf(k); !reflect.DeepEqual(got, []string{"newer"}) {
		t.Fatalf("空事件不该覆盖: %q", got)
	}
}

// 内存: 2 万页面 / 10 万注入点 / 3 千个名字的规模下, 索引常驻不超过 40 MB。
func TestDOMIndexMemoryAtScale(t *testing.T) {
	if testing.Short() {
		// 这个规模的构造要几百毫秒, 短模式也跑, 它是内存护栏的唯一证据。
	}
	names := make([]string, 3000)
	for i := range names {
		names[i] = fmt.Sprintf("param_%04d", i)
	}
	// 事件先造好 (不计入索引的内存), 再量建索引前后的堆。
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
	t.Logf("索引堆增长 %.1f MB (页面 %d, 键 %d, 名字 %d)", float64(grown)/(1<<20), ix.Pages(), len(ix.own), len(ix.ownCnt))
	if grown > 40<<20 {
		t.Fatalf("索引堆增长 %.1f MB 超过 40 MB", float64(grown)/(1<<20))
	}
	runtime.KeepAlive(ix)
	runtime.KeepAlive(pages)
	runtime.KeepAlive(points)
}
