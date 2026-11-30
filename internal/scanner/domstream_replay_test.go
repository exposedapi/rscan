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

// 重放测试: 把真实站点 (某门户的两次扫描) 和生成站点的"抓取事件流"喂给真实的并行 DOM 代码
// (索引、闸门、悔恨闸、提前检测、续测、收尾阶段补缺), 数浏览器访问次数, 对比默认流程。
//
// 浏览器是假的 (只数访问), 调度被同步地一步步驱动 (放行 -> 马上做完), 相当于"DOM 一侧算力无限":
// 这是对提前检测额外成本的上界 —— 现实里 DOM 一侧更慢, 放行的页面更少, 额外成本也更小。
//
// 数据来自 testdata/replay: 两份真实抓取事件流 (一条一行: P 页面 / Q 注入点), 页面脚本挖出的名字
// 用四份真实打包产物挖出的名字清单顶替 (按主机取一份), 以及三次扫描里最大的几个主机的注入点序列。
// 访问次数按"第一轮 + 补缺 + 消息 + 查询串批次"计, 不含原型链污染探测 (每页固定 6 次, 两种流程相同)。

type rEv struct {
	page  bool
	key   string
	name  string   // 注入点: 参数名
	mined []string // 页面: 脚本挖出的名字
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
		// 爬虫登记页面事件时已经去掉了地址里的片段 (stripFragmentURL); 录下来的数据里还带着, 这里补上同样的处理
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

// loadHostSlices 读各主机的注入点序列, 每个目标地址当作一个"没有脚本的页面",
// 在它的第一个注入点出现时完成 (真实的名字动态 + 合成的页面结构; 全是依赖排名的页面, 最坏情形)。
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
	return fmt.Sprintf("提前 %4d/%4d 页 (%.0f%%; 独立 %d 依赖 %d) | 访问 默认 %6d 并行 %6d 多 %+.2f%% | 补缺口 %d 跳过 %d 整页 %d | 悔恨闸 %v",
		r.early, r.pages, r.earlyPct(), r.indep, r.dep, r.offLoads, r.onLoads, r.extraPct(), r.finalDelta, r.finalSkipped, r.finalFresh, r.latched)
}

// countLoads 数假浏览器收到的、属于"第一轮 / 补缺 / 消息 / 查询串"的访问 (不含污染探测和载荷确认)。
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

// replay 按事件流驱动一遍并行 DOM, 再和默认流程比。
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
	d.noWorkers = true // 同步驱动, 不要后台协程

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
		clock += 3 // 悔恨闸每 2 秒最多查一次: 每个页面事件让时钟走 3 秒, 相当于每页都查
		d.absorb()
		drain()
	}
	d.absorb()
	o1 := d.Stats() // 抓取期间 (重叠期) 提前测过的页面数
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
	// 并行流程探测过的 (页面, 位置, 名字) 必须是默认流程的超集
	if miss := diffKeys(g.probed(), f.probed()); len(miss) > 0 {
		t.Errorf("探测集合缺 %d 项, 例如 %v", len(miss), miss[:min(3, len(miss))])
	}
	return res
}

// 真实站点 (某门户) 的两份事件流: 提前检测覆盖一半左右的页面, 而总访问次数几乎不变。
func TestReplayRealStreams(t *testing.T) {
	bundles := loadBundles(t)
	for _, c := range []struct {
		file      string
		minEarly  float64
		maxExtraP float64
	}{
		// live2: 抓取后期全站参数名排名还在漂, 提前测过的依赖页面几乎都要补一次精确位置的片段探针
		// (保留名单不再算覆盖, 见 fragCovered): 实测 +2.73%。旧规则 (保留名单算覆盖) 下是 +0.0x%, 代价换来的是
		// "只读片段前缀的页面也不漏" 的覆盖保证。live.ev 排名稳定, 代价 +0.29%。
		{"live2.ev.tsv", 50, 3.0},
		{"live.ev.tsv", 45, 0.5},
	} {
		t.Run(c.file, func(t *testing.T) {
			evs := loadEvents(t, c.file, bundles)
			r := replay(t, evs, DefaultGate, nil)
			t.Logf("%s: %s", c.file, r)
			if r.earlyPct() < c.minEarly {
				t.Errorf("提前检测的页面应当不少于 %.0f%%: %.1f%%", c.minEarly, r.earlyPct())
			}
			if r.extraPct() > c.maxExtraP {
				t.Errorf("额外的浏览器访问应当不超过 %.1f%%: %.2f%%", c.maxExtraP, r.extraPct())
			}
			if r.onLoads < r.offLoads {
				t.Errorf("并行流程的访问不该比默认流程还少 (那就是少测了): %d < %d", r.onLoads, r.offLoads)
			}
		})
	}
}

// 单主机切片: 每个目标都是依赖全站排名的页面 (没有脚本名字可凑数), 最坏情形。
// 默认闸门 (预热 60 页 + 150 页稳定) 下额外访问要有界 (不超过 1%); 把闸门放低到 30/60 只当压力观察:
// 记录数字、检查探测集合仍是超集, 不卡阈值 (放低闸门就是在拿额外访问换更早的开始)。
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
			t.Logf("%s %s (默认闸门): %s", name, h, r)
			if r.extraPct() > 1.0 {
				t.Errorf("%s %s (默认闸门): 额外访问 %.2f%% 超过 1%%", name, h, r.extraPct())
			}
			rs := replay(t, hosts[h], stress, nil)
			t.Logf("%s %s (压力: 闸门 30/60): %s", name, h, rs)
		}
	}
}

// ---- 生成站点 ----

type lateHV struct {
	name string
	at   float64 // 在抓取进行到这个比例时第一次出现
	on   int     // 出现后有几个端点 (表单) 带着它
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
		mk("S1 模板站点, 六成页面共用脚本, 高价值名字都在前期", func(s *siteSpec) { s.bundleFrac = 0.6; s.bundle = junkBundle }),
		mk("S2 同 S1, 三个高价值名字在 30%/60%/90% 处才出现", func(s *siteSpec) {
			s.bundleFrac = 0.6
			s.bundle = junkBundle
			s.late = []lateHV{{"callback", 0.3, 3}, {"msg", 0.6, 3}, {"jumpUrl", 0.9, 2}}
		}),
		mk("S3 站点自造名字很多 (3000 个, 重复少), 无脚本", func(s *siteSpec) { s.siteNames = 3000; s.zipfS = 1.2; s.hvEarly = []string{"q", "url"} }),
		mk("S4 表单为主, 无脚本, 300 个自造名字, 高价值名字在前期", func(s *siteSpec) { s.bundleFrac = 0 }),
		mk("S5 表单为主, 无脚本, 高价值名字每 8% 出现一个", func(s *siteSpec) {
			s.bundleFrac = 0
			s.hvEarly = []string{"q"}
			s.late = []lateHV{{"search", 0.08, 2}, {"url", 0.16, 2}, {"redirect", 0.24, 2}, {"next", 0.32, 2}, {"lang", 0.4, 2},
				{"tab", 0.48, 2}, {"page", 0.56, 2}, {"title", 0.64, 2}, {"msg", 0.72, 2}, {"callback", 0.8, 2}, {"jumpUrl", 0.88, 2}, {"name", 0.96, 2}}
		}),
		mk("S5b 同 S5, 但晚到的名字是后缀型 (不在静态名单里)", func(s *siteSpec) {
			s.bundleFrac = 0
			s.hvEarly = []string{"q"}
			s.late = []lateHV{{"jumpUrl", 0.08, 2}, {"backUrl", 0.16, 2}, {"imgUrl", 0.24, 2}, {"postUrl", 0.32, 2}, {"nextLink", 0.4, 2}, {"fooRedirect", 0.48, 2}, {"cbUrl", 0.56, 2}}
		}),
		mk("S6 小站点, 40 页", func(s *siteSpec) { s.pages = 40; s.templates = 12; s.bundleFrac = 0.5; s.bundle = junkBundle }),
		mk("S7 脚本为主的单页应用, 九成页面带脚本", func(s *siteSpec) { s.bundleFrac = 0.9; s.bundle = junkBundle }),
	}
}

// 生成站点的最坏情形: 额外访问不超过 4% (超过 5% 直接判错)。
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
				t.Errorf("额外访问 %.2f%% 超过 4%%", r.extraPct())
			}
			if r.extraPct() > 5 {
				t.Fatalf("额外访问 %.2f%% 超过硬上限 5%%", r.extraPct())
			}
			if r.onLoads < r.offLoads {
				t.Errorf("并行流程的访问不该比默认少: %d < %d", r.onLoads, r.offLoads)
			}
		})
	}
	t.Logf("生成站点里最坏的额外访问: %.2f%%", worst)
}

// 乱序 Seq / 重复页面键的事件流: 索引仍与 BuildDOMTargets 一致 (在 domstream_index_test.go 里),
// 这里验证整条流水线在这种流上依然覆盖全部 (探测集合是默认流程的超集)。
func TestReplayDuplicateKeysAndOutOfOrderSeq(t *testing.T) {
	rng := newRand(5)
	var evs []rEv
	for i := 0; i < 400; i++ {
		key := fmt.Sprintf("http://dup.test/p%d", rng.Intn(120)) // 大量重复的页面键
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
	t.Logf("重复键: %s", r)
	if r.onLoads < r.offLoads {
		t.Errorf("并行流程的访问不该比默认少: %d < %d", r.onLoads, r.offLoads)
	}
}
