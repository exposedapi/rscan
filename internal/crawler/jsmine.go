package crawler

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// 前端脚本读取 URL 的典型写法。
//
// 只在出现了这些写法的脚本里挖参数名。不加这道门槛的话, 任何一段 JS 里
// 的对象键访问都会被当成候选参数, 噪声会淹没真正有用的那几个。
var urlReadRe = regexp.MustCompile(
	`location\s*\.\s*(hash|search|href)|URLSearchParams|getParameterByName|getUrlVars?|getVars|parseQuery|queryString|\bqs\s*\.\s*parse`)

// 形似"从解析结果里按名字取值"的写法。
//
// getVars['search_api_fulltext'] 这种括号取键是最常见的形态,
// 真实案例里那个漏洞参数就是这么暴露出来的。
//
// 方括号前面允许是标识符、右圆括号或右方括号, 这样 parseQuery(location.hash)['x']
// 和 arr[0]['x'] 这类写法也能命中, 只认标识符会漏掉很多真实代码。
var bracketKeyRe = regexp.MustCompile(`[A-Za-z0-9_$)\]]\s*\[\s*["']([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']\s*\]`)

// URL 字面量里的查询参数名, 形如 "?ark=" 或 "&highlight="。
//
// 前端拼 URL 时参数名常常只出现在这种片段里, 既不是括号取键也不是 get 调用。
// 真实案例里漏洞参数就是这样暴露的: bundle 中只有 "&ark=/ark:/" 这一处痕迹。
var urlParamRe = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)

// quotedRe 取出 JS 里的字符串字面量。
//
// 参数名规则必须限定在字符串内部匹配。直接在整段代码上跑的话,
// 三元表达式 a?b=c 会被当成查询参数 b, 压缩过的 bundle 里这种误匹配成百上千,
// 名额瞬间被单字母噪声占满, 真正的参数名反而进不来。
var quotedRe = regexp.MustCompile(`["']([^"'
]{2,300})["']`)

// mineURLParams 只在字符串字面量里找形如 ?name= 或 &name= 的参数名。
func mineURLParams(js string) []string {
	var out []string
	for _, q := range quotedRe.FindAllStringSubmatch(js, 20000) {
		lit := q[1]
		if !strings.ContainsAny(lit, "?&") {
			continue
		}
		for _, m := range urlParamRe.FindAllStringSubmatch(lit, 12) {
			out = append(out, m[1])
		}
		if len(out) > 400 {
			break
		}
	}
	return out
}

// searchParams.get('x') 与 getParameterByName('x') 这类直接取参数的调用。
var getterCallRe = regexp.MustCompile(`(?:\.get|getParameterByName|getParam|param)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_.\-]{0,48})["']\s*\)`)

// 明显不是 URL 参数的键名, 挖出来只会浪费探测额度。
var jsNoise = map[string]bool{
	"length": true, "value": true, "type": true, "class": true, "style": true,
	"data": true, "src": true, "href": true, "html": true, "text": true,
	"prototype": true, "constructor": true, "default": true, "options": true,
	"target": true, "event": true, "element": true, "node": true, "index": true,
	"width": true, "height": true, "top": true, "left": true, "display": true,
	"function": true, "object": true, "string": true, "number": true,
	"undefined": true, "null": true, "true": true, "false": true,
	"childNodes": true, "parentNode": true, "innerHTML": true, "className": true,
}

// maxMinedPerScript 限制单个脚本挖出的参数名数量, 防止被压缩后的大文件刷屏。
//
// 这个数没有改, 而且"留哪 32 个"也没有改: 仍然是按规则强弱、再按文件位置取前 32 个,
// 跟改动之前一个不差 (见 MineParamNames)。下游 DOM 检测每页只取 12 个名字,
// 调大它只会让更多名字在内存里白躺着 (每个脚本每页都留一份), 而不会让任何一个多测一次。
// 要改善的只是"谁排前面"; 挤不进前 32 个的高价值名字另有一小份额外名额, 见 maxMinedExtraPerScript。
const maxMinedPerScript = 32

// maxMinedExtraPerScript 是在"前 32 个"之外, 最多再多留几个认得出的高价值名字
// (url、returnUrl、q 这一类, 分数不低于 HighValueParamScore)。
//
// 为什么是"额外"而不是"挤掉": 前 32 个里站点自造的名字 (build_dtl_cd、gugunCode 这一类)
// 是脚本里明写着的参数, 跟认不认得出无关, 不能因为后面来了个 url 就把它们踢出去 ——
// 排序只该改变顺序, 不该改变谁在名单里。实测 isale.land.example.com 的公共脚本有 59 个候选,
// 位置在第 33 位之后的 returnUrl 和 url 原来整个被丢掉; 现在它们进名单并排在最前, 前 32 个一个不少。
//
// 取 12: 下游 DOM 检测每页只测 12 个名字, 额外名额跟它对齐, 这样"改动之前排在前 12 的
// 高价值名字"不会因为额外名额不够而少测。高价值名字的词表不大 (回显、地址、模板三类加几个后缀),
// 一个脚本里排在 32 位之后的通常只有个位数; 每个脚本多留至多 12 个字符串, 内存上可以忽略。
const maxMinedExtraPerScript = 12

// cssWords 是出现在连字符前就说明这不是 URL 参数的词。
// 打包产物里的 CSS-in-JS 会产生大量 margin-top、aria-expanded 这样的键名。
var cssWords = map[string]bool{
	"margin": true, "padding": true, "border": true, "font": true, "text": true,
	"background": true, "flex": true, "grid": true, "align": true, "justify": true,
	"box": true, "list": true, "overflow": true, "white": true, "word": true,
	"line": true, "letter": true, "transform": true, "transition": true,
	"animation": true, "min": true, "max": true, "aria": true, "data": true,
	"webkit": true, "moz": true, "ms": true, "content": true, "pointer": true,
	"scroll": true, "sans": true, "serif": true, "object": true, "backdrop": true,
	"accept": true, "cache": true, "user": false,
}

// looksLikeStyleKey 判断一个名字更像样式键或属性名, 而不是 URL 参数。
func looksLikeStyleKey(n string) bool {
	// JS 的属性路径, 例如 e.constructor、meta.author
	if strings.Contains(n, ".") {
		return true
	}
	// 打包工具和运行时的内部标识
	if strings.HasPrefix(n, "__") {
		return true
	}
	i := strings.IndexByte(n, '-')
	if i <= 0 {
		return false
	}
	return cssWords[strings.ToLower(n[:i])]
}

// minedCand 是一个候选参数名, 连同排序要用的依据。
type minedCand struct {
	name  string
	rule  int // 来自哪条规则: 0 URL 字面量, 1 取参数调用, 2 括号取键; 越小信号越强
	score int // paramScore: 认得出的高价值名字 (url、q、redirect...) 分高, 站点自造的名字一律最低
}

// MineParamNames 从一段 JS 里挖出可能的 URL 参数名。
//
// 这条路是必须有的。表单和链接只能暴露服务端认识的参数,
// 而纯前端读取的参数往往只写在脚本里 —— 页面上没有表单, 也没有任何链接带上它,
// 爬虫再怎么爬也看不见。真实案例里那个漏洞参数虽然恰好也出现在搜索表单里,
// 但换一个没有表单的单页应用, 只靠爬链接就会彻底漏掉。
//
// 留哪些名字: 先按规则强弱 (URL 字面量最强)、再按文件里的出现先后取前 maxMinedPerScript 个 ——
// 这一批跟改动之前完全一样。在它们之外, 排在第 33 位之后的名字里认得出的高价值名字
// (分数不低于 HighValueParamScore), 再按分数高低最多补 maxMinedExtraPerScript 个。
// 所以返回的集合永远是"改动之前那一批"的超集, 至多多出 maxMinedExtraPerScript 个。
//
// 名字的顺序: 先按规则强弱, 同一条规则内认得出的高价值名字在前
// (url、returnUrl、q 这一类), 其余站点自造的名字保持它们在文件里出现的先后。
//
// 以前是"取完前 32 个之后按 ASCII 排序"。排序把强弱信息抹掉了: 下游 DOM 检测每页只取前 12 个,
// 取到的等于是字母表最靠前的 12 个, 而 url、returnUrl 这类一出现就该测的名字如果排在第 33 位之后,
// 会被整个丢掉 —— 实测 4 个真实打包产物 (候选 35 到 65 个) 全都撞到这个上限。
// 现在候选照样只从原来那批里出 (不多扫一个字节), 前 32 个不变, 只是先排序再交出去, 另加一小份高价值名字的额外名额。
func MineParamNames(js string) []string {
	// 门槛: 脚本要么读 URL, 要么拼 URL, 否则不挖。
	// 不设门槛的话, 任意一段 JS 的对象键访问都会变成候选参数。
	if !readsURL(js) && !urlParamRe.MatchString(js) {
		return nil
	}

	seen := map[string]bool{}
	var cands []minedCand
	add := func(rule int, n string) {
		if n == "" || jsNoise[n] || jsNoise[strings.ToLower(n)] || seen[n] {
			return
		}
		if looksLikeStyleKey(n) {
			return
		}
		// 单字符参数名要保留: q、s、id 这类是最常见的搜索参数。
		// 代价很小 —— 片段探测是把所有候选参数一次性拼进同一个 URL 的,
		// 多几个名字只让 URL 长一点, 并不会多发一次请求。
		seen[n] = true
		cands = append(cands, minedCand{name: n, rule: rule, score: paramScore(n)})
	}

	// 三条规则按信号强度排序, 强的先跑。
	//
	// 名额有限, 顺序直接决定结果好坏。实测一个 4MB 的打包产物:
	// 括号取键规则先跑时, 名额全被 CSS-in-JS 的样式键和 aria 属性占满,
	// 真正的漏洞参数被挤出了上限。把最像 URL 参数的规则放前面就正常了。
	for _, n := range mineURLParams(js) {
		add(0, n)
	}
	// 后两条规则只在前面的名额没满时才跑, 跟原来一样: 强规则已经够 32 个,
	// 弱规则的名字排在后面也进不了名额, 白扫一遍几 MB 的全文没有意义。
	for i, re := range []*regexp.Regexp{getterCallRe, bracketKeyRe} {
		if len(cands) >= maxMinedPerScript {
			break
		}
		for _, m := range re.FindAllStringSubmatch(js, 800) {
			add(i+1, m[1])
		}
	}

	cands = keepMinedCands(cands)
	// 稳定排序: 规则弱的在后, 同一规则内分高的在前, 分相同的保持文件里的先后。
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.rule != b.rule {
			return a.rule < b.rule
		}
		return a.score > b.score
	})
	out := make([]string, len(cands))
	for i, c := range cands {
		// 名字是脚本全文的子串, 直接留着会把整份脚本 (几 MB) 一直钉在内存里 ——
		// 而这些名字要跟着脚本缓存和页面记录活到扫描结束。拷贝出来只占几个字节。
		out[i] = strings.Clone(c.name)
	}
	return out
}

// keepMinedCands 决定留哪些候选: 按规则强弱和文件位置排好的前 maxMinedPerScript 个原样保留
// (跟改动之前完全一样), 再从排在它们后面的候选里挑分数不低于 HighValueParamScore 的,
// 按分数高低最多补 maxMinedExtraPerScript 个。
//
// 入参必须已经是"规则强弱、再文件位置"的先后 (add 就是这么往里放的)。返回值保持这个先后:
// 前 32 个在前, 补的名字按各自的原位置接在后面, 之后的稳定排序才能以位置作最后的依据。
func keepMinedCands(cands []minedCand) []minedCand {
	if len(cands) <= maxMinedPerScript {
		return cands
	}
	kept := append(make([]minedCand, 0, maxMinedPerScript+maxMinedExtraPerScript), cands[:maxMinedPerScript]...)
	var tail []int
	for i := maxMinedPerScript; i < len(cands); i++ {
		if cands[i].score >= HighValueParamScore {
			tail = append(tail, i)
		}
	}
	// 分数高的先补; 分数相同的稳定排序保持原位置的先后
	sort.SliceStable(tail, func(a, b int) bool { return cands[tail[a]].score > cands[tail[b]].score })
	if len(tail) > maxMinedExtraPerScript {
		tail = tail[:maxMinedExtraPerScript]
	}
	sort.Ints(tail)
	for _, i := range tail {
		kept = append(kept, cands[i])
	}
	return kept
}

// ParamNameScore 是 paramScore 的导出形式, 给 DOM 检测给全站参数名排序用。
func ParamNameScore(name string) int { return paramScore(name) }

// HighValueParamScore 是"认得出的高价值参数名"的分数下限:
// 达到它的是回显类 (q、search)、地址类 (url、redirect) 和模板类 (lang、tab) 名字,
// 低于它的是站点自造、认不出来的名字。
const HighValueParamScore = scoreTemplate

// mergeRanked 把几份各自已经排好序的名单并成一份。
//
// 按名次轮流取: 每份的第 1 名先进, 然后是每份的第 2 名, 依此类推; 同名只留最靠前的一个。
// 这样一个脚本再大也挤不掉别的脚本的头名 —— 直接首尾相接的话, 第二个脚本的
// 第 1 名要排到第一个脚本的全部名字之后。
func mergeRanked(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for rank := 0; ; rank++ {
		more := false
		for _, l := range lists {
			if rank >= len(l) {
				continue
			}
			more = true
			if n := l[rank]; !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		if !more {
			return out
		}
	}
}

// ScriptRefs 是一个页面上的脚本资源。
type ScriptRefs struct {
	Inline   []string // 内联脚本内容
	External []string // 外部脚本的绝对地址
}

// 单个脚本的体积上限。单页脚本数和全站脚本数的配额见 scriptbudget.go。
const (
	// 单个脚本的体积上限。
	//
	// 这个值一开始设成 1MB, 结果一个真实站点的主 bundle 有 4MB, 整个被跳过,
	// 里面的接口路径和参数名一个都没挖到。现代前端的打包产物普遍是几 MB,
	// 上限定得太保守等于把最有价值的那个文件排除在外。
	maxScriptBytes = 8 << 20
)

// mineScripts 从一个页面的脚本里挖出候选参数名。
//
// 外部脚本按地址全局缓存。同一个站点的几十个页面通常引用同一批打包产物,
// 不缓存的话光下载脚本就能把请求预算耗光。
// ScriptMine 是从一个页面的脚本里读出的全部信息。
type ScriptMine struct {
	Params    []string        // 候选参数名
	Paths     []string        // 站内路径
	Endpoints []MinedEndpoint // 端点与其参数的对应关系
	// Messages 是页面上装的 message 事件处理器。
	//
	// 它回答的是字符探针和污点追踪都答不上来的问题: 这个页面有没有跨窗口
	// 通信的入口, 那个入口检不检查来源。不检查来源又落到危险接收点的,
	// 是任何网页都能投数据进去的真入口。
	Messages []MessageHandler
	// Gadgets 是脚本里"读了从没被赋值的属性, 而它流向危险接收点"的位置。
	//
	// 这是原型链污染从原语变成任意代码执行的那一环。字节本来就在手里,
	// 原先只从这些脚本里抽地址, 等于把最值钱的信息扔了。详见 jssink.go。
	Gadgets []GadgetRead
}

func (c *Crawler) mineScripts(ctx context.Context, base *url.URL, refs ScriptRefs) ScriptMine {
	// 每个来源 (内联脚本、每个外部脚本、service worker) 的名单各自已经排好序,
	// 最后按名次并成页面级的一份 (mergeRanked), 不再按 ASCII 重排。
	var lists [][]string
	add := func(names []string) {
		if len(names) > 0 {
			lists = append(lists, names)
		}
	}
	seenPath := map[string]bool{}
	var paths []string
	addPaths := func(ps []string) {
		for _, p := range ps {
			abs := resolve(base, p)
			if abs != "" && !seenPath[abs] {
				seenPath[abs] = true
				paths = append(paths, abs)
			}
		}
	}

	var endpoints []MinedEndpoint
	var msgs []MessageHandler
	var gadgets []GadgetRead
	var swRefsExt []string
	for _, raw := range refs.Inline {
		// 页面里塞的初始状态是 JSON 转义过的, 不还原就一条地址都对不上。
		js := unescapeIfJSON(raw)
		add(MineParamNames(js))
		endpoints = append(endpoints, MineEndpoints(js)...)
		endpoints = append(endpoints, MineAbsEndpoints(js)...)
		msgs = append(msgs, MineMessageHandlers(js)...)
		gadgets = append(gadgets, MineGadgetReads(js)...)
		// 内联脚本里也常常直接写着前端路由表。
		addPaths(MineRoutes(js))
	}

	fetched := 0
	for _, src := range refs.External {
		// 只数新抓的。命中缓存的脚本不消耗额度, 所以这道闸门挡的是
		// "单个页面一次性吃光全局配额", 不是"这个页面只准看几个脚本"。
		if fetched >= maxNewScriptsPerPage || ctx.Err() != nil {
			break
		}
		// 只抓同源脚本。CDN 上的第三方库既不在授权范围内, 也几乎不含业务参数。
		u, err := url.Parse(src)
		if err != nil || !strings.EqualFold(u.Host, base.Host) { // 主机名不分大小写
			continue
		}
		if !c.cfg.InScope(src) {
			continue
		}

		// 缓存、额度、失败重试都按"去掉会话令牌之后的地址"记账, 取用的仍是第一次见到的写法。
		//
		// Tomcat 会把每个页面里 <script src> 都带上当次请求的会话号, 而 sitemap、归档这类
		// 无令牌的入口每一个都会开一个新会话 —— 同一个脚本于是有几十种写法。
		// 按原样记账的话, 每种写法各抓一遍、各占一个额度 (实测一个 40 页的站 60 个请求变成 249 个),
		// 脚本内容却完全一样。
		key := sessionKey(src)

		c.mu.Lock()
		cached, ok := c.scriptMined[key]
		if ok {
			c.mu.Unlock()
			add(cached)
			continue
		}
		// 额度在这里申请, 也只在这里 —— 缓存命中已经提前返回了。
		// 锁必须一直握到申请完, 否则并发抓取时两个页面会同时看到
		// "还剩一个额度", 双双放行, 配额形同虚设。
		got := c.takeScriptSlot(key)
		c.mu.Unlock()
		if !got {
			// 不 break: 继续走完这一页, 把剩下够得着的脚本如实记进
			// "被额度挡掉"的名单。少发的请求是零, 换来的是一个准确的数字 ——
			// 报"挡掉 1 个"和报"挡掉 40 个", 对使用者是完全不同的两件事。
			continue
		}

		fetched++
		resp, err := c.cli.Do(ctx, newRequest(http.MethodGet, src))
		ok2 := err == nil && !resp.Blocked && len(resp.Body) <= maxScriptBytes
		var names []string
		if ok2 {
			body := resp.Text()
			names = MineParamNames(body)
			// 顺手把脚本里的站内路径也挖出来。打包产物里常常藏着
			// 页面上没有任何链接指向的入口, 只靠爬 a 标签永远到不了。
			addPaths(MinePaths(body))
			// 更有价值的是端点和参数的对应关系: 应用自己的代码里写着
			// 每个端点接受哪些参数, 照着读比猜准得多。
			endpoints = append(endpoints, MineEndpoints(body)...)
			// 完整写法的跨主机接口。jsPathRe 只认 / 开头的地址, 这一类原先整个看不见。
			addPaths(MineAbsURLs(body))
			endpoints = append(endpoints, MineAbsEndpoints(body)...)
			// 注册调用多数在内联脚本里, 但框架把它封装进运行时的也不少
			swRefsExt = append(swRefsExt, MineServiceWorkers(body)...)
			// 外部脚本才是 message 处理器的主要藏身处 —— 实测 bns.example.com 上
			// 那个 eval 就写在 milo.js 里, 页面本身干干净净。
			msgs = append(msgs, MineMessageHandlers(body)...)
			// 危险数据流。脚本已经下载回来了, 只抽地址等于把最值钱的信息扔了。
			gadgets = append(gadgets, MineGadgetReads(body)...)

			// 再往下一层: 还原 source map 拿到打包前的原文, 取回惰性分包。
			// 压缩产物上正则能认出来的只是一部分, 而单页应用首页只加载入口
			// 那一个分包, 其余路由和接口调用都在没被加载的分包里。
			deep := c.deepMine(ctx, src, body, 0)
			names = mergeRanked(names, deep.Params)
			addPaths(deep.Paths)
			endpoints = append(endpoints, deep.Endpoints...)
		}
		c.mu.Lock()
		if ok2 {
			c.scriptMined[key] = names
		} else {
			// 抓失败时不能按"挖到了, 结果是空"来缓存。
			//
			// 原来失败也照写缓存, 于是下一个页面查到 ok 为真、内容为空,
			// 直接跳过 —— 一次超时就让整轮扫描对这个打包产物永久失明,
			// 而且没有任何提示。脚本是端点的主要藏身处, 丢一个丢的是一整片视野。
			//
			// 但也不能无限重试: 一个始终打不开的脚本被几十个页面引用时,
			// 每个页面都试一遍就是几十个白费的请求。所以给固定的重试次数,
			// 用完了再落成"确实拿不到", 之后不再碰。
			c.noteScriptFailure(key)
		}
		c.mu.Unlock()
		add(names)
	}

	var swRefs []string
	for _, raw := range refs.Inline {
		js := unescapeIfJSON(raw)
		addPaths(MinePaths(js))
		addPaths(MineAbsURLs(js))
		// 注册调用绝大多数写在内联脚本里
		swRefs = append(swRefs, MineServiceWorkers(js)...)
	}

	swRefs = append(swRefs, swRefsExt...)

	// service worker 的预缓存清单: 单页应用每一个页面的地址都在里面。
	// 它既不在 <script src> 里, 又因为 .js 后缀会被当静态资源滤掉,
	// 注册调用还多半写在不走深挖的内联脚本里 —— 三道门叠在一起,
	// 原先一个字节都读不到。
	if len(swRefs) > 0 && ctx.Err() == nil {
		sw := c.fetchServiceWorkers(ctx, base, swRefs)
		add(sw.Params)
		addPaths(sw.Paths)
		endpoints = append(endpoints, sw.Endpoints...)
	}

	return ScriptMine{
		Params:    mergeRanked(lists...),
		Paths:     paths,
		Endpoints: dedupeEndpoints(endpoints),
		Messages:  dedupeHandlers(msgs),
		Gadgets:   dedupeGadgetReads(gadgets),
	}
}

// dedupeEndpoints 按路径归并, 合并同一端点在不同代码位置出现时各自带的参数。
//
// 归并的同时把路径和参数名拷贝一份: 它们是脚本全文的子串, 而端点会被登记成注入点
// 活到扫描结束, 不拷贝的话每个有端点的脚本 (几百 KB 到几 MB) 都被一个参数名钉在内存里。
func dedupeEndpoints(in []MinedEndpoint) []MinedEndpoint {
	idx := map[string]int{}
	var out []MinedEndpoint
	for _, e := range in {
		e.Path = strings.Clone(e.Path)
		params := make([]string, len(e.Params))
		for i, p := range e.Params {
			params[i] = strings.Clone(p)
		}
		e.Params = params
		if i, ok := idx[e.Path]; ok {
			out[i].Params = dedupeStrings(append(out[i].Params, e.Params...))
			continue
		}
		idx[e.Path] = len(out)
		out = append(out, e)
	}
	return out
}

// maxPathsPerScript 限制单个脚本挖出的路径数量。
const maxPathsPerScript = 60

// MinePaths 从一段 JS 里挖出站内路径。
func MinePaths(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range jsPathRe.FindAllStringSubmatch(js, 600) {
		p := m[1]
		// 静态资源不是入口, 挖出来只会撑爆抓取队列
		if hasStaticSuffix(p) || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) >= maxPathsPerScript {
			break
		}
	}
	return out
}

// staticSuffixes 是不值得作为页面入口抓取的资源后缀。
var staticSuffixes = []string{
	".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
	".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip",
	".map",
}

func hasStaticSuffix(p string) bool {
	q := p
	if i := strings.IndexByte(q, '?'); i >= 0 {
		q = q[:i]
	}
	low := strings.ToLower(q)
	for _, s := range staticSuffixes {
		if strings.HasSuffix(low, s) {
			return true
		}
	}
	return false
}

// 运行期请求里值得跟进的资源类型。
// 静态资源不是入口, 记录它们只会把抓取队列撑爆。
var usefulResourceTypes = map[string]bool{
	"XHR":        true,
	"Fetch":      true,
	"Document":   true,
	"Script":     false, // 脚本另有专门的挖掘流程
	"Other":      true,
	"WebSocket":  false,
	"Stylesheet": false,
	"Image":      false,
	"Font":       false,
	"Media":      false,
}

// absorbRequests 把页面运行期间发出的请求转成可继续跟进的地址,
// 同时为其中带查询参数的请求生成注入点。
//
// 这是最可靠的一类发现: 这些请求是应用自己发出来的, 端点真实存在,
// 参数名和取值也都是业务本来就在用的, 不存在猜错或者凭空造出来的问题。
func (c *Crawler) absorbRequests(reqs []RenderRequest) []string {
	var out []string
	for _, r := range reqs {
		if !usefulResourceTypes[r.Type] {
			continue
		}
		if !c.cfg.InScope(r.URL) || c.cfg.IsDangerous(r.URL) {
			continue
		}
		if hasStaticSuffix(r.URL) {
			continue
		}
		method := strings.ToUpper(r.Method)
		if method == "" {
			method = http.MethodGet
		}
		// 只跟进 GET。应用自己发的 POST 往往会改数据, 重放有副作用。
		if method != http.MethodGet {
			continue
		}
		out = append(out, normalizeURL(r.URL))
	}
	return out
}

// shortenURL 截短 URL 用于日志单行显示。
func shortenURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 70 {
		return u
	}
	return u[:40] + "..." + u[len(u)-25:]
}

// MinedEndpoint 是从脚本里读出的一个端点及其参数。
type MinedEndpoint struct {
	Path   string
	Params []string
}

// paramFragRe 匹配 URL 拼接中的参数片段, 形如 "&ark=" 或 "?id="。
var paramFragRe = regexp.MustCompile(`["'][?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)

// endpointParamWindow 是路径字面量之后用于关联参数的字符窗口。
//
// 前端拼 URL 通常是一串连续的 concat 或模板串, 路径和各个参数挨在一起。
// 实测一个真实站点: 路径字面量和漏洞参数之间只隔 63 个字符。
// 窗口定在几百字符, 既够覆盖一次完整的拼接, 又不会串到下一段代码。
const endpointParamWindow = 400

// MineEndpoints 从脚本里读出"端点 + 参数"的对应关系。
//
// 这和猜参数是两码事。应用自己的代码里写着这个端点接受哪些参数,
// 照着读出来就是了。真实案例里的那段代码长这样:
//
//	"/in/imageReader.xhtml?id=" ... .concat(a ? "&ark=/ark:/".concat(a) : "")
//
// 路径和两个参数名写在同一次 URL 拼接里。只挖路径会漏掉参数,
// 只挖参数又不知道它属于哪个端点, 两者必须一起读才有意义。
func MineEndpoints(js string) []MinedEndpoint {
	locs := jsPathRe.FindAllStringSubmatchIndex(js, 600)
	if len(locs) == 0 {
		return nil
	}

	var out []MinedEndpoint
	for k, loc := range locs {
		lit := js[loc[2]:loc[3]]
		path, params := splitPathQuery(lit)
		if path == "" || hasStaticSuffix(path) {
			continue
		}

		// 向后扫描一个窗口, 但不越过下一个路径字面量
		params = append(params, paramsInWindow(js, loc[1], windowEnd(js, loc[1], locs, k))...)

		if len(params) == 0 {
			continue
		}
		out = append(out, MinedEndpoint{Path: path, Params: dedupeStrings(params)})
		if len(out) >= 120 {
			break
		}
	}
	return out
}

// splitPathQuery 把 "/a/b?x=" 拆成路径和参数名。
func splitPathQuery(lit string) (string, []string) {
	i := strings.IndexByte(lit, '?')
	if i < 0 {
		return lit, nil
	}
	path := lit[:i]
	var params []string
	for _, pair := range strings.Split(lit[i+1:], "&") {
		if j := strings.IndexByte(pair, '='); j > 0 {
			params = append(params, pair[:j])
		}
	}
	return path, params
}

// queryNoise 是"绝不可能出现在查询串里"的名字。
//
// 和 jsNoise 分开是必要的, 不是洁癖。jsNoise 拦的是对象键访问里的
// DOM 属性, 在那个场景下 target、value、type 确实全是噪声。
// 但端点参数是从真实 URL 字面量的 ?name= 里读出来的 —— 写在查询串里的
// target 就是 target, 而且正是开放重定向和 XSS 最常出现的参数名之一。
//
// 两张表合成一张, 等于拿一边的噪声换另一边的漏报。实测 bing.html 上
// "?a=1&amp;target=2" 这条, target 被当成 DOM 属性直接丢了。
//
// 所以这张表只留 JS 内部标识: 它们出现在查询串里没有任何意义。
var queryNoise = map[string]bool{
	"prototype": true, "constructor": true, "__proto__": true,
	"innerhtml": true, "outerhtml": true, "textcontent": true,
	"classname": true, "childnodes": true, "parentnode": true,
	"nodetype": true, "nodename": true, "undefined": true,
}

// dedupeStrings 归并一组参数名, 顺带剥掉 HTML 实体前缀并剔除 JS 内部标识。
func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		// HTML 属性里的 &amp; 会让每个参数名都多顶一个 amp; 前缀。
		// 实测 bing.html: 同一个地址被读成 resMode,amp;op_usm,amp;wid,...,
		// 参数名全错, 探测发出去也白发。页面和脚本走的是同一条挖掘路径,
		// 在这里统一剥掉最省事。
		s = strings.TrimPrefix(s, "amp;")
		if s == "" || seen[s] || queryNoise[strings.ToLower(s)] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
