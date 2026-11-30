package scanner

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// DOMTarget 是一个待做 DOM 检测的页面, 以及该页面上值得尝试的参数名。
type DOMTarget struct {
	URL    string
	Params []string
	// MsgShapes 是照着这个页面自己的 message 处理器拼出的消息。
	//
	// 为空时只投通用形状。有值时额外投这几条 —— 它们是唯一可能
	// 走进"先校验结构再干活"那类处理器的写法。
	MsgShapes []map[string]string
}

// slotKind 描述"把一个值放进页面"的具体方式。
type slotKind int

const (
	// slotFragmentWhole 整个片段就是值: #VALUE
	slotFragmentWhole slotKind = iota
	// slotFragmentQuery 片段里装着查询串: #?name=VALUE
	//
	// 这种写法在 Drupal 的 facets、各类前端路由里非常普遍。
	// 片段不会随 HTTP 请求发给服务端, 所以服务端日志里查不到,
	// 纯服务端的扫描器也完全看不见, 只能在浏览器里测。
	slotFragmentQuery
	// slotFragmentBare 片段里是裸的键值对: #name=VALUE
	slotFragmentBare
	// slotQuery 真实查询串: ?name=VALUE, 测的是前端脚本读取它的路径
	slotQuery

	// ---- 以下不在 URL 里, 必须在页面脚本跑起来之前先布置好 ----

	// slotWindowName window.name。跨页面保留, 是最经典的可控输入,
	// 攻击者可以在自己的页面上设好再跳转过来。
	slotWindowName
	// slotReferrer document.referrer。来源页面的地址, 攻击者完全可控。
	slotReferrer
	// slotPostMessage 通过 postMessage 投递。跨窗口通信的处理器
	// 经常直接把收到的数据塞进 innerHTML。
	slotPostMessage
	// slotStorage localStorage 与 sessionStorage。
	slotStorage
	// slotCookie document.cookie。
	slotCookie
)

// slot 是一个具体的注入位置。
type slot struct {
	kind  slotKind
	param string
	taint string
}

// Label 返回用于报告展示的数据源名称。
func (s slot) Label() string {
	switch s.kind {
	case slotFragmentWhole:
		return "location.hash"
	case slotFragmentQuery:
		return "location.hash:?" + s.param
	case slotFragmentBare:
		return "location.hash:" + s.param
	case slotQuery:
		return "location.search:" + s.param
	case slotWindowName:
		return "window.name"
	case slotReferrer:
		return "document.referrer"
	case slotPostMessage:
		return "postMessage"
	case slotStorage:
		return "localStorage"
	case slotCookie:
		return "document.cookie"
	}
	return "unknown"
}

// IsURL 表示这个位置的值通过 URL 传入。
func (s slot) IsURL() bool {
	switch s.kind {
	case slotFragmentWhole, slotFragmentQuery, slotFragmentBare, slotQuery:
		return true
	}
	return false
}

// IsFragment 表示该位置位于 URL 片段中。
//
// 片段有个特别之处: 它根本不参与 HTTP 请求, 服务端看不到也拦不住。
// 非 URL 的输入源同样不经过服务端, 一并归入这一类。
func (s slot) IsFragment() bool { return s.kind != slotQuery }

// stripFragment 去掉 URL 上已有的片段。
func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// buildSlots 为一个页面规划出全部待测位置。
//
// 所有污点共享同一个随机前缀, 只在末尾用不同后缀区分。
// 浏览器里的钩子按前缀判断"这是不是我们的数据", Go 这边再按完整污点
// 反查具体是哪个参数。一个前缀同时满足两边的需要。
func buildSlots(t DOMTarget, prefix string, maxParams int) []slot {
	names := dedupeNames(t.URL, t.Params, maxParams)

	i := 0
	next := func() string {
		s := prefix + taintSuffix(i)
		i++
		return s
	}

	slots := []slot{{kind: slotFragmentWhole, taint: next()}}
	for _, n := range names {
		slots = append(slots,
			slot{kind: slotFragmentQuery, param: n, taint: next()},
			slot{kind: slotQuery, param: n, taint: next()},
		)
	}
	// 非 URL 的输入源各占一个位置。它们与参数名无关, 每个页面一份就够。
	for _, k := range []slotKind{
		slotWindowName, slotReferrer, slotPostMessage, slotStorage, slotCookie,
	} {
		slots = append(slots, slot{kind: k, taint: next()})
	}
	return slots
}

// NonURLSlots 返回需要在页面脚本之前布置的位置。
func NonURLSlots(slots []slot) []slot {
	var out []slot
	for _, s := range slots {
		if !s.IsURL() {
			out = append(out, s)
		}
	}
	return out
}

// SourceTaintsFor 把非 URL 位置整理成浏览器需要的布置指令。
func SourceTaintsFor(slots []slot) verify.SourceTaints {
	var st verify.SourceTaints
	for _, s := range slots {
		switch s.kind {
		case slotWindowName:
			st.Name = s.probeValue()
		case slotReferrer:
			st.Referrer = s.probeValue()
		case slotPostMessage:
			st.Message = s.probeValue()
		case slotStorage:
			st.Storage = s.probeValue()
		case slotCookie:
			st.Cookie = s.probeValue()
		}
	}
	return st
}

// SourceTaintsWithPayload 把某个非 URL 位置换成真实载荷, 其余留空。
func SourceTaintsWithPayload(s slot, value string) verify.SourceTaints {
	var st verify.SourceTaints
	switch s.kind {
	case slotWindowName:
		st.Name = value
	case slotReferrer:
		st.Referrer = value
	case slotPostMessage:
		st.Message = value
	case slotStorage:
		st.Storage = value
	case slotCookie:
		st.Cookie = value
	}
	return st
}

// taintSuffix 生成定长的纯字母后缀。
//
// 定长是必须的。后缀变长时, 前缀+"a" 会成为 前缀+"aa" 的前缀,
// 而归因用的是子串匹配, 于是第 27 个槽位一出现, 前面的槽位就开始互相串。
// 这个坑在槽位少于 26 个时完全看不出来, 一加输入源立刻暴露。
//
// 纯字母保证污点整体只含字母数字, 一定能原样穿过任何编码器活着回来。
func taintSuffix(i int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	n := len(letters)
	return string(letters[(i/n)%n]) + string(letters[i%n])
}

// dedupeNames 合并页面自身的查询参数、外部传入的候选参数和通用参数名。
// 页面自身的参数优先级最高, 通用参数只用来填满剩余额度。
func dedupeNames(rawURL string, extra []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || len(out) >= limit {
			return
		}
		seen[n] = true
		out = append(out, n)
	}

	if u, err := url.Parse(rawURL); err == nil {
		var own []string
		for k := range u.Query() {
			own = append(own, k)
		}
		sort.Strings(own)
		for _, k := range own {
			add(k)
		}
	}
	for _, n := range extra {
		add(n)
	}
	for _, n := range commonFragmentParams {
		add(n)
	}
	return out
}

// commonFragmentParams 是前端脚本最常从 URL 里读取的参数名。
// 页面自身没有暴露参数时, 用它们来兜底。
var commonFragmentParams = []string{
	"q", "s", "search", "query", "keyword", "keywords", "term", "text",
	"id", "name", "title", "msg", "message", "error", "lang", "locale",
	"url", "redirect", "next", "return", "callback", "ref", "from",
	"page", "tab", "view", "filter", "category", "path", "section", "data",
}

// FragmentSlots 和 QuerySlots 把待测位置按是否进入片段分成两组。
func FragmentSlots(slots []slot) []slot { return filterSlots(slots, true) }

// QuerySlots 返回需要写进查询串的位置。
func QuerySlots(slots []slot) []slot { return filterSlots(slots, false) }

func filterSlots(slots []slot, frag bool) []slot {
	var out []slot
	for _, s := range slots {
		if !s.IsURL() {
			continue
		}
		if s.IsFragment() == frag {
			out = append(out, s)
		}
	}
	return out
}

// FragmentProbeURL 只往片段里放污点, 一次放进全部片段位置。
//
// 这个探测对服务端完全不可见: URL 片段根本不会随 HTTP 请求发出去。
// 所以它不会触发任何 WAF 规则, 也不会在对方的访问日志里留下痕迹,
// 可以放心地一次塞进很多参数。
//
// 片段统一拼成 ?a=1&b=2 的形式。读取整个片段的脚本会拿到这一整串,
// 里面同样含有各个污点; 解析片段的脚本则会拿到单个污点。一份片段覆盖两类读法。
func FragmentProbeURL(base string, slots []slot) string {
	clean := stripFragment(base)
	var pairs []string
	whole := ""
	for _, s := range slots {
		switch s.kind {
		case slotFragmentQuery, slotFragmentBare:
			pairs = append(pairs, s.param+"="+s.probeValue())
		case slotFragmentWhole:
			whole = s.probeValue()
		}
	}
	if whole != "" {
		pairs = append(pairs, whole+"="+whole)
	}
	if len(pairs) == 0 {
		return clean
	}
	return clean + "#?" + strings.Join(pairs, "&")
}

// 单次查询串探测最多携带的参数个数。
//
// 这个上限是被真实目标教出来的: 往 URL 里一次塞十几个陌生参数,
// Akamai 会直接返回拦截页。同样的页面只放片段则完全正常,
// 因为片段压根不会发给服务端。查询串探测必须克制。
const maxQueryProbeParams = 4

// QueryProbeURL 把查询串位置分成若干小批, 每批一个 URL。
// 返回空切片表示没有适合探测的参数。
func QueryProbeURL(base string, slots []slot) []string {
	clean := stripFragment(base)
	u, err := url.Parse(clean)
	if err != nil {
		return nil
	}

	var usable []slot
	for _, s := range slots {
		if s.kind == slotQuery && safeParamName(s.param) {
			usable = append(usable, s)
		}
	}
	if len(usable) == 0 {
		return nil
	}

	var out []string
	for i := 0; i < len(usable); i += maxQueryProbeParams {
		j := i + maxQueryProbeParams
		if j > len(usable) {
			j = len(usable)
		}
		uu := *u
		q := uu.Query()
		for _, s := range usable[i:j] {
			q.Set(s.param, s.probeValue())
		}
		uu.RawQuery = q.Encode()
		out = append(out, uu.String())
	}
	return out
}

// safeParamName 过滤掉名字本身就含特殊字符的参数。
// f[0] 这类 Drupal facet 参数带方括号, 放进查询串很容易被 WAF 判成攻击特征,
// 而它们几乎不可能是前端 XSS 的入口。
func safeParamName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// PayloadURL 为单个位置构造带真实 payload 的 URL。
func PayloadURL(base string, s slot, value string) string {
	clean := stripFragment(base)

	switch s.kind {
	case slotFragmentWhole:
		return clean + "#" + encodeFragment(value)
	case slotFragmentQuery:
		return clean + "#?" + s.param + "=" + encodeFragment(value)
	case slotFragmentBare:
		return clean + "#" + s.param + "=" + encodeFragment(value)
	case slotQuery:
		u, err := url.Parse(clean)
		if err != nil {
			return clean
		}
		q := u.Query()
		q.Set(s.param, value)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return clean
}

// encodeFragment 对片段内容做全字节百分号编码。
// 浏览器对片段里的特殊字符处理不一致, 全部编码才能保证页面脚本
// 拿到的就是我们写进去的那串内容。
func encodeFragment(s string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(s)*3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hex[c>>4], hex[c&0x0f])
	}
	return string(out)
}

// domTargetParamKeep 是每个 DOM 目标最多保留的候选参数名个数。
//
// buildSlots 每页只取前 maxDOMParamsPerPage (12) 个: dedupeNames 先放页面 URL
// 自带的名字 (至多 12 个), 再依次放清单里没出现过的, 取满为止。清单去重之后的
// 前 K 个 (K >= 12) 里, 至多有"URL 自带的个数"个已经被放过, 所以永远还剩够用的 ——
// 第 K 个之后的名字一个都轮不到。也就是说超出的部分留着只占内存: 原来每个目标
// 都拷一份全站名字, 实测 8.5k 个页面 x 3k 个名字, 堆多出 442MB。
//
// 取 64 是 12 的五倍多, 给页面自带名字与清单重名、清单里的空白项留足余量;
// 截断保持行为的性质由 TestTruncationKeepsFirstTwelveIdentical 在随机输入上压过。
const domTargetParamKeep = 64

// BuildDOMTargets 把抓取结果整理成 DOM 检测目标。
//
// 目标不只是"抓到的页面"。表单的提交地址即使从没被爬虫访问过,
// 也一样是前端脚本会读参数的页面 —— 真实案例里那个搜索页就是这么来的:
// 首页上有个 action 指向它的表单, 参数名也写在表单里,
// 但没有任何 a 标签链到它, 纯靠爬链接永远到不了。
//
// 参数名有三个来源, 按可信度排序:
//  1. 该页面自身的查询串和表单字段, 最准
//  2. 该页面脚本里挖出的名字, 覆盖那些只存在于前端的参数。
//     挖掘时已经按信号强弱排好了名次, 这里保持原顺序, 不再按字母重排
//  3. 全站出现过的名字。认得出的高价值名字 (q、url、redirect、lang 这一类,
//     见 crawler.ParamNameScore) 在前, 同分的按出现在多少个页面上排,
//     然后才是站点自造的名字, 同样按出现页数排
//
// 每个目标只留前 domTargetParamKeep 个 (见该常量)。之后 dedupeNames 再补一份通用参数名兜底。
func BuildDOMTargets(pages []string, points []*model.InjectionPoint, jsParams map[string][]string, handlers map[string][]crawler.MessageHandler) []DOMTarget {
	params := map[string]map[string]bool{}
	order := []string{}

	touch := func(raw string) string {
		key := stripFragment(raw)
		if _, ok := params[key]; !ok {
			params[key] = map[string]bool{}
			order = append(order, key)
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
		key := touch(pt.Base.URL)
		// 路径点的名字是内部伪名 (append / seg0..segN), 浏览器端脚本不可能读到
		// 叫这个名字的参数; 放进来只会在每页 12 个名额里白占位置, 把真正挖出的
		// 名字挤到后面。LocBrowser 同理 (名字是 window.name 之类的来源标签)。
		// URL 本身上面的 touch 已经登记, DOM 目标不变。
		// LocJSON 有意保留: 扁平的 JSON 字段名可能就是前端读的参数名。
		if isPseudoNameLocation(pt.Location) {
			continue
		}
		params[key][pt.Name] = true
	}
	for pageURL := range jsParams {
		touch(pageURL)
	}

	// 全站出现过的参数名, 以及各自出现在多少个页面上。前端脚本常常在任意页面上
	// 读同一批参数, 所以把它们作为每个页面的备选, 排在页面自有参数之后。
	freq := map[string]int{}
	for _, m := range params {
		for n := range m {
			freq[n]++
		}
	}
	counted := map[string]bool{}
	for pageURL, names := range jsParams {
		own := params[stripFragment(pageURL)]
		clear(counted)
		for _, n := range names {
			// 同一个名字在同一个页面上只算一次 (页面自身的点里已经算过的也不再算)
			if counted[n] || own[n] {
				continue
			}
			counted[n] = true
			freq[n]++
		}
	}
	globalNames := rankGlobalNames(freq)

	out := make([]DOMTarget, 0, len(order))
	for _, key := range order {
		var own []string
		for n := range params[key] {
			own = append(own, n)
		}
		sort.Strings(own)

		merged := mergeDOMNames(own, jsParams[key], globalNames, domTargetParamKeep)
		// 这个页面上挖到的 message 处理器, 拼成能被接住的消息形状。
		//
		// 污点值这里先留占位: 真正的污点在每次探测时才生成,
		// 到 SourceTaintsFor 那一步再替换进去。
		var shapes []map[string]string
		if len(handlers) > 0 {
			shapes = BuildMessageShapes(handlers[key], msgShapeTaintPlaceholder)
		}
		out = append(out, DOMTarget{URL: key, Params: merged, MsgShapes: shapes})
	}
	return out
}

// isPseudoNameLocation 判断该位置的 Name 是不是内部伪名而非 URL 参数名。
func isPseudoNameLocation(l model.ParamLocation) bool {
	return l == model.LocPath || l == model.LocBrowser
}

// rankGlobalNames 给全站的参数名排出先后: 认得出的高价值名字在前 (分高的先),
// 其余站点自造的名字在后; 同一档里出现在越多页面上的越靠前, 最后按名字排, 结果可复现。
//
// 只排一次, 每个页面取它的前几个用 —— 不能每个页面各排一遍。
func rankGlobalNames(freq map[string]int) []string {
	names := make([]string, 0, len(freq))
	tier := make(map[string]int, len(freq))
	for n := range freq {
		names = append(names, n)
		if sc := crawler.ParamNameScore(n); sc >= crawler.HighValueParamScore {
			tier[n] = sc
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := names[i], names[j]
		if tier[a] != tier[b] {
			return tier[a] > tier[b]
		}
		if freq[a] != freq[b] {
			return freq[a] > freq[b]
		}
		return a < b
	})
	return names
}

// mergeDOMNames 把页面自身、页面脚本、全站三份名字按这个优先级并成一份,
// 去掉重名和空白项, 最多留 limit 个。
//
// 去重规则和 dedupeNames 一致 (先去首尾空白), 所以对同样的 limit 它取出的结果
// 跟"三份原样首尾相接"完全一样 —— 只是不再拷贝用不上的那一长串。
func mergeDOMNames(own, mined, globals []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{own, mined, globals} {
		for _, n := range list {
			n = strings.TrimSpace(n)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// DebugProbe 是调试用的探测 URL 描述。
type DebugProbe struct {
	URL    string
	Prefix string
	Slots  int
}

// ProbeURLForDebug 按正式流程构造一次片段探测 URL, 供排查使用。
func ProbeURLForDebug(t DOMTarget) DebugProbe {
	prefix := "xqdebug01"
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	return DebugProbe{URL: FragmentProbeURL(t.URL, FragmentSlots(slots)), Prefix: prefix, Slots: len(slots)}
}

// probeValue 是这个位置实际送出去的探针值。
//
// 污点本身只用来归因 (它是这个值的前缀, 所以归因逻辑不受影响),
// 后面跟着的几个无害字符用来回答"尖括号活不活得下来"。
// 不带这几个字符的话, 只能知道"数据流到了危险接口", 不知道它到底打不打得通 ——
// 实测这正是一大类误报的来源。
func (s slot) probeValue() string { return s.taint + angleProbe }

// maxMsgShapes 是单个页面最多构造几条消息。
//
// 每条都要多等一轮投递, 而一个页面上值得试的处理器就那么几个。
// 设上界是为了不让某个装了几十个监听器的页面把时间耗光。
const maxMsgShapes = 6

// BuildMessageShapes 按挖出来的处理器拼出能被接住的消息。
//
// 规则: 门槛字段填它要求的值, 其余字段放污点。
// 门槛字段本身不放污点 —— 放了就进不了那条分支, 整条构造白费。
//
// 只给不校验来源的处理器构造。校验来源的外站发不进去, 拼得再准也没用,
// 白白多花投递时间。
func BuildMessageShapes(hs []crawler.MessageHandler, taint string) []map[string]string {
	var out []map[string]string
	seen := map[string]bool{}
	for _, h := range hs {
		if h.ChecksOrigin || len(h.Fields) == 0 || len(out) >= maxMsgShapes {
			continue
		}
		shape := map[string]string{}
		tainted := false
		for _, f := range h.Fields {
			if v, ok := h.Guards[f]; ok {
				shape[f] = v
				continue
			}
			shape[f] = taint
			tainted = true
		}
		// 每个字段都是门槛就没地方放污点了, 这条构造测不出任何数据流。
		if !tainted {
			continue
		}
		key := fmt.Sprint(shape)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, shape)
	}
	return out
}

// msgShapeTaintPlaceholder 是构造消息时的污点占位符。
//
// 消息形状在抓取阶段就拼好了, 而污点是每次探测现生成的随机串,
// 两者时机对不上。先放占位符, 投递前再替换成当次的污点。
const msgShapeTaintPlaceholder = "__RSCAN_MSG_TAINT__"

// fillMessageShapes 把占位符换成本次探测真正用的污点。
func fillMessageShapes(shapes []map[string]string, taint string) []map[string]string {
	if len(shapes) == 0 || taint == "" {
		return nil
	}
	out := make([]map[string]string, 0, len(shapes))
	for _, sh := range shapes {
		cp := make(map[string]string, len(sh))
		for k, v := range sh {
			if v == msgShapeTaintPlaceholder {
				v = taint
			}
			cp[k] = v
		}
		out = append(out, cp)
	}
	return out
}
