package scanner

import (
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// domTopN 是全站参数名排名里真正会被用到的名次数: 每页最多取 maxDOMParamsPerPage 个名字,
// 页面自己的名字 (URL 查询串、注入点、脚本挖出的) 排在全站名字前面, 所以全站排名里
// 前 domTopN 名之外的名字一个都轮不到 (推导见 domTargetParamKeep)。
const domTopN = maxDOMParamsPerPage

// domKeepN 是索引实际保留的排名名次数。只留 12 名在"名字首尾带空白"这种极端情况下不够:
// 排名里 "q" 和 " q " 是两个名字, 合并时被当成同一个 (mergeDOMNames 先去空白), 占掉的名次
// 不产出名字, 真正补满 12 个槽位要往后多看几名。BuildDOMTargets 看的是前 domTargetParamKeep 名,
// 这里取同样多, 名字就与它逐个一致; 常规情况下深度仍然只有 12 以内。
const domKeepN = domTargetParamKeep

// domIndex 是 BuildDOMTargets 里"全站参数名排名"那一半的增量版, 只给并行 DOM 模式的
// 结算闸门用: 边爬边维护每个名字的全站出现页数, 以及排名的前 domKeepN 名。
//
// 它只是临时快照: 最终要测哪些名字仍然由抓取结束后的 BuildDOMTargets 现算, 这里的排名
// 只决定"提前测哪一批"。所以它和最终排名有出入是允许的 (出入只会变成收尾阶段的补测),
// 不允许的是因为它而少测 —— 少测由收尾阶段按最终名字逐项补齐兜住, 见 domresume.go。
//
// 计数口径与 BuildDOMTargets 逐条一致: 一个名字的出现页数 = 自带它的目标个数
// + 页面脚本里挖到它、且该页面自己没有这个名字的页面个数。计数只增不减 (重复页面键覆盖时例外,
// 见 AddPage), 所以前 domKeepN 名只可能被"发生过变动的名字"挤进来, 不必每次全量重排。
//
// 内存: 只存名字计数和各页面脚本名字的切片头 (与爬虫共用同一份底层数组), 不为任何目标
// 复制全站名字清单。
type domIndex struct {
	own      map[string]map[string]struct{} // 目标键 -> 该目标自带的名字 (来自注入点)
	minedOf  map[string][]string            // 页面键 -> 该页面脚本挖出的名字 (只存切片头)
	minedSeq map[string]uint64              // 页面键 -> 上述名字的写入流水号
	ownCnt   map[string]int
	minCnt   map[string]int
	tier     map[string]int // 名字 -> 档位分 (认得出的高价值名字才有, 其余为 0)

	top     []string            // 当前全站排名的前 domKeepN 名
	changed map[string]struct{} // 上次排名之后计数变过的名字
	full    bool                // 有计数减少过: 下次排名要全量重算 (只在重复页面键被覆盖时发生)

	pages int // 已消化的完成页面数 ("时间"的刻度)
	// lastChange[d] 是 top[:d] 这个前缀的"成员集合"最后一次变动时的 pages 值 (d = 1..domKeepN)。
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

// AddPoint 消化一个新注入点。口径同 BuildDOMTargets: 请求头和 Cookie 类的点不算。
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
	// 伪名过滤必须和 BuildDOMTargets (domsource.go) 逐字同一个口径, 否则提前阶段和
	// 收尾阶段的名字集合不一致: 路径点的 append / seg0..segN 会白占每页 12 个名额,
	// 还会因为"出现在几乎每个路径形状上"挤进全站排名, 把真正挖到的名字顶掉 ——
	// 于是本该"提前测完直接跳过"的页面全部变成补测, 浏览器访问凭空多出几个百分点。
	//
	// 位置同样要对齐: BuildDOMTargets 是 touch(key) 之后才 continue, 键照样算 DOM 目标。
	// 所以这里也必须先把 ix.own[key] 建出来再返回 —— 提前返回会让"只有路径点、没有
	// 页面事件"的键 (addPathPoints 吃的是去掉查询串的地址, 这种键很常见) 从提前队列里
	// 整个消失, 那是另一种负优化。
	if isPseudoNameLocation(pt.Location) {
		return
	}
	if _, ok := m[pt.Name]; ok {
		return
	}
	m[pt.Name] = struct{}{}
	ix.ownCnt[pt.Name]++
	// 该页面脚本先挖到过同名参数、已经记过一次: 现在改记为"自带", 总数不变。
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

// AddPage 消化一个抓取完毕的页面: 记下脚本挖出的名字, 并让"时间"前进一格。
//
// 同一个落点地址可能被多个入口抓到。BuildDOMTargets 看到的是 jsParams 里"最后写入"的那一份,
// 而本事件是在 fetchOne 末尾才登记的, 先后顺序可能和写入顺序不一致 —— 所以凭 Seq 比较:
// 只有 Seq 不小于已记的才替换 (替换时先扣掉旧的计数, 排名要全量重算一次)。
func (ix *domIndex) AddPage(p crawler.DonePage) {
	ix.pages++
	if len(p.Mined) == 0 {
		return
	}
	key := stripFragment(p.URL)
	prev, hasPrev := ix.minedOf[key]
	if hasPrev && p.Seq < ix.minedSeq[key] {
		return // 更晚写入的那份已经在了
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

// Rerank 把上次以来变过的名字并进排名, 并登记哪些有序前缀的成员集合发生了变动。
// 复杂度只与变动的名字个数有关, 与全站名字总数无关 (重复页面键覆盖后的那一次全量重算除外)。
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
	// 逐个前缀比较"成员集合"是否变了。结算看的是集合而不是顺序: 一个页面取的是
	// "前 d 名里不属于它自带的那些", 前缀里名字的先后不影响它取到谁 (见 Plan)。
	old := ix.top
	ix.top = out
	for d := 1; d <= domKeepN; d++ {
		if !samePrefixSet(old, ix.top, d) {
			ix.lastChange[d] = ix.pages
		}
	}
}

// samePrefixSet 比较 a[:d] 与 b[:d] 的成员集合 (不足 d 的部分按空位算, 所以名单变长也算变动)。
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

// Top 返回当前全站排名的前 domKeepN 名 (只读, 重排时整体换新切片, 旧的不会被改)。
func (ix *domIndex) Top() []string { return ix.top }

// GateParams 是结算闸门的两个参数。
type GateParams struct {
	// Warmup 是至少要消化多少个完成页面之后, 才放行"依赖全站排名"的页面。
	Warmup int
	// Stable 是某个排名前缀连续多少个完成页面没有变动才算"结算"。
	Stable int
}

// DefaultGate 是默认闸门参数, 依据是对两份真实抓取事件流的重放 (见 domstream_sim_test.go)。
var DefaultGate = GateParams{Warmup: 60, Stable: 150}

// Settled 报告依赖深度为 d 的页面现在能不能放行: d = 0 (完全不依赖全站排名) 永远可以;
// 否则要求已经消化了至少 Warmup 个完成页面, 而且 top[:d] 的成员集合连续 Stable 个完成页面没有变过。
func (ix *domIndex) Settled(g GateParams, d int) bool {
	if d <= 0 {
		return true
	}
	if d > domKeepN {
		d = domKeepN
	}
	return ix.pages >= g.Warmup && ix.pages-ix.lastChange[d] >= g.Stable
}

// Pages 是已消化的完成页面数。
func (ix *domIndex) Pages() int { return ix.pages }

// MinedOf 返回页面当前登记的脚本名字 (与 BuildDOMTargets 取 jsParams[key] 一致)。
func (ix *domIndex) MinedOf(key string) []string { return ix.minedOf[key] }

// OwnNames 返回目标自带的名字 (已排序, 与 BuildDOMTargets 里 own 的取法一致)。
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

// Plan 按当前排名算出一个目标现在要测的名字, 以及它依赖全站排名的深度。
//
// 名字直接调用 BuildDOMTargets 用的同一批函数 (mergeDOMNames + dedupeNames), 所以
// "如果全站排名此刻就是最终排名, 得到的就是最终名字" 是构造出来的, 不是巧合。
//
// 深度 d: 该目标的名字只取决于全站排名的前 d 名 (按成员集合)。d = 0 表示 URL 自带 + 目标自带 +
// 脚本挖出的名字已经凑满 12 个, 全站排名一个都用不上 —— 这样的目标不受排名变动影响, 无需等待。
// 深度最大到 domKeepN。注意 d = 0 只说明"不依赖全站排名": 目标自带的名字之后还可能增加 (后面的页面里才发现的表单),
// 那种情况仍会在收尾阶段变成一次补测。
func (ix *domIndex) Plan(key string, mined []string) (names []string, depth int) {
	own := ix.OwnNames(key)
	top := ix.top
	names = dedupeNames(key, mergeDOMNames(own, mined, top, domTargetParamKeep), maxDOMParamsPerPage)

	base := uniqueBase(key, own, mined)
	if len(base) >= maxDOMParamsPerPage {
		return names, 0
	}
	// 在 base 之后依次数全站名字, 数法和 mergeDOMNames / dedupeNames 一致: 先去首尾空白,
	// 空的、已出现过的 (包括排名里自己重复的) 不占槽位。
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
	// 排名里的名字不够补满: 之后任何一个新名字都会改变结果, 依赖整份排名。
	return names, domKeepN
}

// uniqueBase 是 dedupeNames 在"全站名字之前"的那一段: URL 自带查询名 (排序) + 目标自带 + 脚本挖出的,
// 去首尾空白、去重、去空。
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
