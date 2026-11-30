package crawler

import (
	"net/url"
	"sort"
	"strings"
)

// 抓取队列的两道"签名"闸门: 分面导航与取值路由。
//
// 端点签名 = 方法 + 主机 + 路径形状 + 排序后的参数名, 同一个签名最多抓
// maxPagesPerEndpoint 个实例。这条规则对"参数名相同、取值不同"的详情页很准,
// 但在两种站点上一头一尾都出问题:
//
//	分面导航   /shop?color=a&size=b&brand=c ... 每个页面都提供"再加一个筛选条件"的链接,
//	           参数名的每个子集都是一个新签名, k 个筛选条件就是 2^k 个签名、每个抓三页。
//	           实测 k=8 时抓了 277 页, 而这些页面是同一份模板, 注入点只有 10 个。
//	取值路由   index.php?page=X、?mod=、?r=、ThinkPHP 的 ?m=&c=&a=、Joomla 的 ?option=&view= ——
//	           X 的取值决定走哪段处理器, 参数名却永远一样, 于是整个站点被折叠成
//	           三个页面, 其余处理器里的表单一个都看不到 (12 个处理器只抓到 3 个)。
//
// 两道闸门方向相反: 前者把过多的页面收回来, 后者把被误折叠的页面放出来。
// 都只作用于"排不排进抓取队列", 注入点照旧对每个发现的地址登记 (pointsFromURL 不受影响)。
//
// 两道闸门配合的方式: 已经把取值展开进签名的路由参数不再算"筛选条件" (取值路由的页面
// 是处理器, 不是同一模板的筛选变体), 否则 ?m=Home&c=X 这类全是路由参数的地址会被分面闸门
// 的额外名额卡死。反过来, 多个路由参数取值的笛卡尔积由 routeComboCap 限住,
// 免得分面爆炸换个参数名又回来。

// facetGateEnabled 是分面导航闸门的总开关, 默认关。
//
// 关掉是因为复审在构造的站点上证明它会丢页面: 参数名不在取值路由那十二个里、又靠名字组合
// 才能走到不同页面的"前端控制器"站点上, 一个 15 个组合页各链向一个独有页面的夹具里,
// 额外名额用完之后有 4 个页面抓不到 (20 条发现变 16 条); 只有某个三筛选条件的组合才链向
// 某个处理器的站点, 在深度 4 以上原来抓得到、现在抓不到。而它换来的只是"少抓同一模板的排列组合"
// —— 效率, 不是新发现 (注入点数一模一样), 而且只在夹具上量过, 没有一个真实站点上的收益证据。
// 收益没有证据、损失有证据, "不能负优化"就不该开。
//
// 代码和测试都留着 (测试里把开关打开), 想开只需要把它改成 true 并拿真实的分面导航站点验证一次。
var facetGateEnabled = false

// facetExtraAllowance 是同一路径上"只是已知参数名的新组合"共用的额外抓取名额。
//
// 六个: 分面导航夹具 (k=8, 每个筛选条件三个取值) 上, 八个单参数入口各抓三页 = 24 页,
// 再加这六个组合页和首页, 一共 31 页, 而不设这道闸门是 277 页; 注入点与端点数一模一样。
// 留几个而不是零个, 是因为有的站点只有某个参数组合才链向某个处理器,
// 组合页一个都不抓的话那条路就断了 (见 TestFacetCombinationStillReachable)。
const facetExtraAllowance = 6

// facetMaxNamesPerPath 是单个路径上最多记多少个不同的参数名。
//
// 一个路径上出现几十个不同的参数名, 本身就是参数被当成枚举输入的信号, 不是真正的筛选条件。
// 记满之后新名字一律不算"新"(走额外名额), 状态不会随着 URL 数量无界增长。
const facetMaxNamesPerPath = 64

// facetMaxPaths 是最多为多少个 (主机, 路径形状) 记分面状态。
//
// 超出之后不再限制新路径 (回落到原来的行为), 只损失优化、不损失覆盖。
// 每条状态是一个小 map, 两万条约十来兆, 比 seenURL 为同样多的地址占的还少。
const facetMaxPaths = 20000

// routeValueCap 是每个 (主机, 路径形状, 路由参数名) 上最多让多少个不同取值各自成为签名的一部分。
//
// 八个: 站点的顶层入口 (首页、关于、产品、新闻……) 通常就是这个量级,
// 再多的取值多半是内容 ID 一类的数据、不是处理器。超出的取值回落到原签名,
// 仍然共用原来那三个名额 —— 覆盖面只会比以前多, 不会少。
const routeValueCap = 8

// routeComboCap 是每个 (主机, 路径形状) 上最多让多少种路由取值组合各自成为签名。
//
// 十六种: 每个参数名的八个取值上限只管单个参数, 管不住多个路由参数的笛卡尔积 ——
// ?tab=&view=&mod= 三个参数各八个取值就是 512 种组合, 那和分面导航是同一种爆炸,
// 只是换了参数名。十六种够放"模块 × 控制器"这种真实的两级路由, 也就是单个参数上限的两倍;
// 再多的组合回落到原签名, 共用原来那三个名额。
const routeComboCap = 16

// routeValueMaxLen 是能当路由取值的字符串最长多长。
//
// 处理器名都很短 (home、com_content、site/index)。更长的多半是搜索词或整段数据,
// 不该进签名, 也免得往内存里存一堆长串。
const routeValueMaxLen = 64

// routeMaxKeys 是路由取值集合与取值组合集合各自最多记多少个键 (主机, 路径形状[, 参数名])。
//
// 与 facetMaxPaths 同理: 超出后新键不再展开签名, 回落到原行为。
const routeMaxKeys = 20000

// routeViewNames 是"取值决定渲染哪个视图"的参数名。
//
// 只收视图选择类的名字。带动作含义的 (action、act、do、op、cmd、task、method、func、fn、step)
// 一律不收: 扫描器只读不写, 而这类参数的不同取值恰恰常常对应"删除"、"提交"、"下一步"之类
// 有副作用的处理器, 把它们展开成一个个独立的页面去抓, 等于系统性地去点它们。
// 破坏性判定 (config.IsDangerous) 只看路径和整条 URL 里的关键词, 并不逐个取值检查,
// 所以这一层必须从源头上不放行。取值里带动词的同理, 见 routeVerbTokens。
var routeViewNames = map[string]bool{
	"page": true, "mod": true, "module": true, "view": true, "tab": true, "route": true,
	"r": true, "c": true, "m": true, "option": true, "controller": true, "section": true,
}

// routeVerbTokens 是"带状态改变含义"的动词词。取值里只要有一个词 (按 - _ . / 和驼峰切开) 在表里,
// 这个取值就不展开成路由。
//
// 名字上排除动作类参数 (routeViewNames) 还不够: ?mod=disable_user、?page=cancel_order 这类
// 视图选择类参数的取值同样可能是有副作用的处理器, 而 config.IsDangerous 只认一张关键词表,
// 表里没有的动词 (ban、disable、cancel、revoke、clear、empty、terminate、uninstall ……)
// 它挡不住。扫描器只读不写, 不能把这类取值一个个展开去访问。
// 整词匹配, 不是子串: newsletter、payment、orders、runtime 这类不受影响。
var routeVerbTokens = map[string]bool{
	"ban": true, "disable": true, "enable": true, "cancel": true, "revoke": true, "clear": true,
	"empty": true, "terminate": true, "uninstall": true, "install": true, "restart": true,
	"reboot": true, "shutdown": true, "stop": true, "start": true, "kill": true, "reset": true,
	"flush": true, "purge": true, "drop": true, "delete": true, "remove": true, "logout": true,
	"logoff": true, "signout": true, "unsubscribe": true, "approve": true, "reject": true,
	"publish": true, "unpublish": true, "activate": true, "deactivate": true, "backup": true,
	"restore": true, "import": true, "export": true, "sync": true, "run": true, "execute": true,
	"exec": true, "send": true, "pay": true, "buy": true, "order": true, "checkout": true,
	"confirm": true, "submit": true, "upgrade": true, "update": true, "save": true, "create": true,
	"add": true, "edit": true, "new": true,
}

// routeVerbMaxLen 是匹配动词词时用的缓冲区长度: 比表里最长的词 (unsubscribe, 11 个字母) 长,
// 更长的词不可能在表里, 直接放弃比对。缓冲区放在栈上, 匹配本身不产生分配。
const routeVerbMaxLen = 16

// routePagerWords 是"翻页"一类的词: 它们是导航, 不是处理器。
var routePagerWords = map[string]bool{
	"next": true, "prev": true, "previous": true, "last": true, "first": true,
	"more": true, "older": true, "newer": true,
}

// routePagerMaxPrefix 是"字母前缀 + 数字"型翻页里字母前缀最长几个字母。
//
// 六个: p、pg、tab、page、pages 都在内, 更长的前缀多半是真正的名字。
// 与前面的数字/十六进制/UUID/随机串判据合起来, 覆盖翻页的常见写法 (p2、page-2、page_4、tab2、pg3)。
const routePagerMaxPrefix = 6

// facetState 是一个 (主机, 路径形状) 上的分面状态。
type facetState struct {
	names map[string]bool // 该路径上已经见过的参数名
	extra int             // 已经用掉的额外名额
}

// queryGate 是一个带查询串的 URL 拆开之后, 两道闸门要用的东西。
// 只为带 ? 的地址构造, 没有查询串的地址 (绝大多数) 一步都不多走。
type queryGate struct {
	pathKey string   // 主机 + 路径形状
	names   []string // 参与分面判断的参数名, 排序, 不含已展开进签名的路由参数
	routes  []routeVal
	// overflow 为真表示有路由取值因为"取值个数已满"而没能展开进签名。
	overflow bool
	// suffix 是最终拼进签名的路由取值部分, 空表示没有展开。
	suffix string
	// verbLike 为真表示有视图选择类参数的取值带状态改变动词。这样的地址整条不展开路由
	// (它的路由参数退回普通参数名), 按原来的签名折叠, 而且只能用原来那三个名额里
	// 没被路由页占去的部分 —— 抓到的个数不能比原来多。
	verbLike bool
	// baseSig 是没拼路由取值之前的端点签名 (调用方 collect 填)。
	baseSig string
}

// routeVal 是一个进入签名的路由取值。
type routeVal struct {
	name, value string
	key         string // routeVals 的键
	param       string // 查询串里参数名的原写法 (verbLike 时退回普通参数名用)
}

// routeKind 是一个取值在取值路由里的归类。
type routeKind int

const (
	routeKindData    routeKind = iota // 数据 (翻页、ID、令牌、形状不对的串): 不展开
	routeKindHandler                  // 像处理器名: 展开
	routeKindVerb                     // 形状像处理器名, 但带状态改变动词: 不展开, 整条地址也不展开
)

// routeValueOK 判断一个取值是不是像"处理器名"。
//
// 四层判断。形状: 以字母开头, 由字母、数字、下划线、短横线组成, 可以用单个 . 或 / 分段
// (site/index、admin.php、com_content), 别的一概不是 —— 协议头、查询串、"../" 之类的
// 路径穿越、被 % 编码的整段地址都不是处理器名。这一层是实测补的: 归档地址里 ?r= 常常是
// 跳转地址 (?r=http://x.example), ?page= 后面常常挂着别人扫过来的 ../../etc/passwd,
// 把它们当路由展开, 等于替归档里的探测流量再向目标发一遍。
//
// 动词: 有一个词是状态改变动词 (cancel_order、disable_user、ban ……) 的不是处理器, 见 routeVerbTokens。
//
// 翻页: 字母前缀 + 数字 (p2、page-2、tab2、pg3) 与 next/prev/older/newer 这类词是翻页, 不是处理器。
//
// 数据: 数字、十六进制串、UUID、随机令牌是数据不是路由 —— 判据直接复用路径折叠的那一套
// (digitsToPlaceholder), 于是 ?page=2 ... ?page=40 这种翻页原样折叠, 一个都不放出来。
func routeValueOK(v string) bool {
	return routeValueKind(v) == routeKindHandler
}

// routeValueKind 是 routeValueOK 的完整版: 除了"是不是处理器名", 还分出"形状对、但带动词"这一类,
// 让调用方知道这条地址上有一个值得警惕的取值。
func routeValueKind(v string) routeKind {
	if !routeValueShapeOK(v) {
		return routeKindData
	}
	// 动词先于翻页/数据判断: 带动词的取值不管像不像十六进制 (add、bad ……) 都要认出来。
	if hasVerbToken(v) {
		return routeKindVerb
	}
	if looksLikePagination(v) {
		return routeKindData
	}
	if digitsToPlaceholder("/"+v) != "/"+v {
		return routeKindData
	}
	return routeKindHandler
}

// routeValueShapeOK 只看形状: 以字母开头, 字母/数字/下划线/短横线, 单个 . 或 / 分段, 不以分隔符结尾。
func routeValueShapeOK(v string) bool {
	if v == "" || len(v) > routeValueMaxLen {
		return false
	}
	sep := true // 上一个字符是分隔符 (或还没开始): 此处不能再放分隔符
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			sep = false
		case c >= '0' && c <= '9', c == '_', c == '-':
			if i == 0 {
				return false // 必须以字母开头
			}
			sep = false
		case c == '.', c == '/':
			if sep {
				return false
			}
			sep = true
		default:
			return false
		}
	}
	return !sep // 不能以分隔符结尾
}

// looksLikePagination 判断一个取值是不是翻页: 至多 routePagerMaxPrefix 个字母, 可选一个 - _ 或空格,
// 再跟一串数字 (不分大小写), 或者是 next/prev/previous/last/first/more/older/newer 这类词。
func looksLikePagination(v string) bool {
	if routePagerWords[strings.ToLower(v)] {
		return true
	}
	i := 0
	for i < len(v) && v[i]|0x20 >= 'a' && v[i]|0x20 <= 'z' {
		i++
	}
	if i > routePagerMaxPrefix {
		return false
	}
	if i < len(v) && (v[i] == '-' || v[i] == '_' || v[i] == ' ') {
		i++
	}
	if i >= len(v) {
		return false // 没有数字: 纯字母的词不是翻页
	}
	for ; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// hasVerbToken 判断取值里有没有状态改变动词词。按 - _ . / 切词, 小写字母或数字后紧跟大写字母
// 也算词的边界 (cancelOrder 切成 cancel 和 Order); 逐词不分大小写地查 routeVerbTokens。
// 不产生分配: 词存在栈上的定长缓冲里。
func hasVerbToken(v string) bool {
	var buf [routeVerbMaxLen]byte
	n := 0
	tooLong := false
	// flush 结束当前这个词: 命中动词返回 true, 并清空缓冲。
	flush := func() bool {
		hit := n > 0 && !tooLong && routeVerbTokens[string(buf[:n])]
		n, tooLong = 0, false
		return hit
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '-' || c == '_' || c == '.' || c == '/':
			if flush() {
				return true
			}
			continue
		case c >= 'A' && c <= 'Z':
			if i > 0 && (v[i-1] >= 'a' && v[i-1] <= 'z' || v[i-1] >= '0' && v[i-1] <= '9') && flush() {
				return true
			}
			c |= 0x20
		}
		if n < len(buf) {
			buf[n] = c
			n++
		} else {
			tooLong = true
		}
	}
	return flush()
}

// newQueryGate 拆开一个 URL。没有查询串、或者解析失败时返回 nil。
func newQueryGate(raw string) *queryGate {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	g := &queryGate{pathKey: u.Host + digitsToPlaceholder(u.Path)}
	for k, vs := range q {
		lk := strings.ToLower(k)
		if routeViewNames[lk] && len(vs) > 0 {
			switch routeValueKind(vs[0]) {
			case routeKindHandler:
				g.routes = append(g.routes, routeVal{name: lk, value: vs[0], key: g.pathKey + "|" + lk, param: k})
				continue
			case routeKindVerb:
				g.verbLike = true
			}
		}
		g.names = append(g.names, k)
	}
	if g.verbLike {
		// 有带动词的取值: 整条地址不展开, 其余路由参数退回普通参数名, 按原来的签名折叠。
		for _, r := range g.routes {
			g.names = append(g.names, r.param)
		}
		g.routes = nil
	}
	sort.Strings(g.names)
	sort.Slice(g.routes, func(i, j int) bool { return g.routes[i].name < g.routes[j].name })
	return g
}

// routeSuffix 返回要拼到端点签名后面的路由取值部分 (调用方持有 c.mu)。
//
// 每个取值要么是这个 (路径, 参数名) 上见过的, 要么八个名额还没满; 整个组合要么见过,
// 要么组合名额还没满。不满足的取值回落到原签名 (overflow)。
//
// 这里只查不记: 取值要等地址真正通过全部闸门、入队之后才由 routeCommit 记下,
// 免得被别的闸门挡下的地址白白占掉八个名额里的一个。
func (c *Crawler) routeSuffix(g *queryGate) string {
	if len(g.routes) == 0 {
		return ""
	}
	var parts []string
	newKeys := 0 // 本地址要新建的键数: 上限要连它们一起算, 否则一个地址带几个路由参数名就会越线
	for i := range g.routes {
		r := &g.routes[i]
		set := c.routeVals[r.key]
		if set == nil {
			if len(c.routeVals)+newKeys >= routeMaxKeys {
				g.overflow = true // 键太多了, 不再为新键展开
				r.key = ""
				continue
			}
			newKeys++
		}
		if !set[r.value] && len(set) >= routeValueCap {
			g.overflow = true
			r.key = ""
			continue
		}
		parts = append(parts, r.name+"="+r.value)
	}
	if len(parts) == 0 {
		return ""
	}
	suffix := "|" + strings.Join(parts, "&")
	// 取值组合也要设上限: 单个参数八个取值管不住多个路由参数的笛卡尔积。
	combos := c.routeCombos[g.pathKey]
	if !combos[suffix] && (len(combos) >= routeComboCap || (combos == nil && len(c.routeCombos) >= routeMaxKeys)) {
		g.overflow = true
		for i := range g.routes {
			g.routes[i].key = ""
		}
		return ""
	}
	g.suffix = suffix
	return suffix
}

// routeCommit 记下这个地址带进签名的路由取值 (调用方持有 c.mu)。
func (c *Crawler) routeCommit(g *queryGate) {
	if g.suffix != "" {
		combos := c.routeCombos[g.pathKey]
		if combos == nil {
			combos = map[string]bool{}
			c.routeCombos[g.pathKey] = combos
		}
		combos[g.suffix] = true
		// 路由页也占原签名的名额, 只给 verbLike 的地址算账用 (路由页自己不受原签名名额限制)。
		if _, ok := c.routedUnder[g.baseSig]; ok || len(c.routedUnder) < routeMaxKeys {
			c.routedUnder[g.baseSig]++
		}
	}
	for _, r := range g.routes {
		if r.key == "" {
			continue // 没能进签名的取值不记
		}
		set := c.routeVals[r.key]
		if set == nil {
			set = map[string]bool{}
			c.routeVals[r.key] = set
		}
		set[r.value] = true
	}
}

// facetAdmit 判断一个带查询串的地址能不能排进抓取队列 (调用方持有 c.mu)。
//
// 规则: 这条路径上出现了没见过的参数名就放行; 否则它只是已知参数名的又一种组合,
// 只能从这条路径共用的 facetExtraAllowance 个额外名额里扣。
// 只有一个参数名 (路由参数不算) 的地址不受限 —— 它们归"同签名最多三个"管,
// 那条规则对它们本来就是准的。
func (c *Crawler) facetAdmit(g *queryGate) bool {
	if !facetGateEnabled || len(g.names) == 0 {
		return true
	}
	st := c.facet[g.pathKey]
	if st == nil {
		if len(c.facet) >= facetMaxPaths {
			return true
		}
		st = &facetState{names: map[string]bool{}}
		c.facet[g.pathKey] = st
	}
	novel := false
	for _, n := range g.names {
		if st.names[n] {
			continue
		}
		if len(st.names) >= facetMaxNamesPerPath {
			continue
		}
		st.names[n] = true
		novel = true
	}
	if len(g.names) < 2 || novel {
		return true
	}
	if st.extra >= facetExtraAllowance {
		return false
	}
	st.extra++
	return true
}
