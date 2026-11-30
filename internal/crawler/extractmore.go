package crawler

import (
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// 这个文件收的是同一类东西: 字节已经下载回来了, 但我们没从里面读出来的入口。
//
// 实测过一遍 —— 造一页含八种带链接构造的 HTML 喂给提取器, 只认出两种。
// 漏掉的那些不是边角料: formaction 漏的是一整个带参数的 POST 端点,
// 内联事件处理器漏的是前端驱动的跳转, noscript 漏的是整套无脚本页面。
// 这些都不用多发一个请求, 纯粹是从已有字节里多读几眼。

// formOverrideCap 限制单个表单最多派生几个 formaction 变体。
//
// 一个表单挂十几个按钮通常是工具条, 但它们指向不同后端接口的情况确实存在
// (保存/另存/导出/删除各走各的)。取六: 够覆盖常见的几档操作,
// 又不至于一个页面就把抓取队列撑开。
const formOverrideCap = 6

// formOverrides 找出表单里覆盖提交目标的按钮。
//
// HTML 规范里 button 和 input[type=submit|image] 可以带 formaction,
// 提交时它会顶掉 form 自己的 action。也就是说同一组字段其实能打到
// 好几个不同的接口, 而页面上只有一个 <form> 标签。
// 只看 form.action 的爬虫, 看到的是这组端点里的一个。
//
// formmethod 一并读出来: 表单写着 GET、按钮写着 POST 的情况很常见,
// 方法搞错了, 请求打过去多半直接被打回, 等于没扫。formenctype 同理 (multipart 与否决定请求体的格式)。
//
// 归属按规范: 写了 form=别的表单 的后代按钮不算这个表单的; 写在表单外面、form= 指过来的按钮算
// (own 为 nil 时只看后代)。几种按钮不产生变体: 标签是删除类的 (Delete / 删除 ……, 同 formIsDestructive 的口径 ——
// 它打的是删除接口, 只是地址里碰巧没有危险词) 和 formmethod=dialog 的 (不发请求)。
func formOverrides(base *url.URL, n *html.Node, own *formOwn) []*Form {
	var out []*Form
	seen := map[string]bool{}

	consider := func(x *html.Node) {
		if len(out) >= formOverrideCap || !submitsForm(x) {
			return
		}
		raw, ok := attr(x, "formaction")
		if !ok || strings.TrimSpace(raw) == "" {
			return
		}
		act := resolve(base, raw)
		if act == "" {
			return
		}
		name, _ := attr(x, "name")
		if destructiveText(submitLabel(x, name)) {
			return
		}
		method := ""
		if v, ok := attr(x, "formmethod"); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "post":
				method = "POST"
			case "dialog":
				return
			default:
				method = "GET"
			}
		}
		key := method + " " + act
		if seen[key] {
			return
		}
		seen[key] = true
		ov := &Form{Action: act, Method: method}
		if v, ok := attr(x, "formenctype"); ok {
			ov.Enctype = strings.ToLower(strings.TrimSpace(v))
		}
		out = append(out, ov)
	}

	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if len(out) >= formOverrideCap {
			return
		}
		if x.Type == html.ElementNode {
			switch strings.ToLower(x.Data) {
			case "button", "input":
				if !own.foreign(x, n) {
					consider(x)
				}
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	for _, x := range own.attached(n) {
		if x.Data == "button" || x.Data == "input" {
			consider(x)
		}
	}
	return out
}

// submitsForm 判断这个元素点下去会不会提交表单。
//
// button 默认 type=submit, 所以没写 type 的算提交;
// 写了 button 或 reset 的不算 —— 那种按钮上的 formaction 浏览器根本不理,
// 跟着它去请求就是凭空造了一个不存在的端点。
func submitsForm(x *html.Node) bool {
	t, has := attr(x, "type")
	t = strings.ToLower(strings.TrimSpace(t))
	if strings.EqualFold(x.Data, "button") {
		return !has || t == "submit"
	}
	return t == "submit" || t == "image"
}

// applyOverride 用变体的 action/method 复制出一个新表单。
//
// 字段要整套带过去, 而且必须是深拷贝。共享同一个 map 的话,
// 后面给某个变体填探针值会同时改掉原表单, 两个端点的扫描互相污染。
func applyOverride(baseForm *Form, ov *Form) *Form {
	f := &Form{
		Method:  baseForm.Method,
		Action:  ov.Action,
		Enctype: baseForm.Enctype,
		// 提交计数随字段一起带着, 这样对变体调 formIsDestructive 和对原表单口径一致
		submitTotal:  baseForm.submitTotal,
		submitBenign: baseForm.submitBenign,
		// 变体和原表单是同一张表单的不同 action, 这条证据一起带过去只为保持字段完整。
		//
		// 今天它改变不了任何判定: applyOverride 只在 formIsDestructive(原表单) 为假之后才被调用,
		// 而变体的 submitTotal / submitBenign 是照抄的, 所以对变体再判一次结果必然相同。
		// 带着它是为了以后有别的调用方对变体单独判定时口径不漂 —— 不要据此以为它堵住了某个绕过。
		deadDestructive: baseForm.deadDestructive,
		Fields:          make(map[string]string, len(baseForm.Fields)),
		Order:           append([]string(nil), baseForm.Order...),
	}
	if ov.Method != "" {
		f.Method = ov.Method
	}
	if ov.Enctype != "" {
		f.Enctype = ov.Enctype
	}
	for k, v := range baseForm.Fields {
		f.Fields[k] = v
	}
	return f
}

// eventHandlerAttr 判断一个属性名是不是内联事件处理器。
//
// 不枚举具体事件名。on 开头、后面是纯字母, 这个形状本身就只有事件处理器会用,
// 而枚举法必然跟不上 —— onpointerrawupdate 这种新事件一直在加,
// 漏一个就是漏掉那个页面上所有的跳转目标。
func eventHandlerAttr(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if len(k) < 5 || !strings.HasPrefix(k, "on") {
		return false
	}
	for i := 2; i < len(k); i++ {
		if k[i] < 'a' || k[i] > 'z' {
			return false
		}
	}
	return true
}

// handlerPaths 从内联事件处理器里捞出站内路径。
//
// onclick="location.href='/x'"、onmouseover="window.open('/y')" 这类写法
// 在企业应用里遍地都是: 页面上压根没有 a 标签, 导航全靠脚本。
// 复用挖内联脚本用的那条正则 —— 处理器体本来就是 JS, 规则该是同一套。
//
// 只读以 / 开头的字面路径, 最多 8 条, 且没有斜杠的值直接返回 (绝大多数 on* 属性
// this.className='on'、MM_swapImage(...) 一个正则都不跑) —— 这就是改动前的全部行为, 一个字节没变。
// 刻意不读的几类 (复审证明各自会替用户点确认, 或者拿不到足够的依据):
//   - 不带斜杠的相对写法 location.href='delUser.do?id=3'
//   - 处理器里写完整地址 (https://host/p) 的写法
//   - href / action / formaction 里 javascript: 伪协议的脚本体
//
// 它们里面 confirm('确定删除?') 之后的删除 / 禁用 / 关闭类动作, 名字千奇百怪
// (disable / closeAccount / delUser / rm_item), IsDangerous 只有十几个英文关键词拦不住。
// 这些读取面曾加过一次又按负责人的决定整体撤掉, 不要重新开。
func handlerPaths(val string) []string {
	if len(val) < 3 || !strings.Contains(val, "/") {
		return nil
	}
	var out []string
	for _, m := range jsPathRe.FindAllStringSubmatch(val, 8) {
		out = append(out, m[1])
	}
	return out
}

// noscriptDepthCap 限制 noscript 嵌套解析的层数。
const noscriptDepthCap = 2

// noscriptDoc 把 noscript 的内容当 HTML 重新解析出来。
//
// x/net/html 在开启脚本的模式下, 把 noscript 的内容当成纯文本收着,
// 里面的 a、form 一个都不会变成节点 —— 浏览器也是这么做的。
// 但扫描器关心的不是浏览器怎么渲染, 是服务端认不认这些地址:
// noscript 里通常放着整套无脚本回退页面, 那是一个平行的、
// 往往更老也更少被人扫过的入口面。
//
// 内容为空或没有标记时返回 nil, 调用方跳过即可 —— 这里本来就是尽力而为。
// 后两个返回值是 parseDoc 的旗标 (这一段走了限深后备 / 后备树被节点数上限截断), 由调用方并进 PageInfo,
// 子文档里触发的后备不会因此在页面级的计数里隐形。
func noscriptDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "<") {
		return nil, false, false
	}
	// 解析器因为嵌套太深报错时走限深后备 (见 parsefallback.go), 不再整段丢掉。
	return parseDoc([]byte(raw))
}

// commentBudget 是单个页面最多重新解析几段注释。
//
// 注释里挖东西是笔小账, 不能让它变成大账: 有些页面 (尤其是老 CMS 和
// 模板引擎生成的) 会挂上成百段注释, 每段都重新走一遍 HTML 解析器,
// 花的时间比整页解析还多。几十段足够覆盖真正有料的那些。
const commentBudget = 40

// maxCommentBytes 是单段注释参与重新解析的长度上限。
//
// 注释里整段塞进一个压缩后的模板是常见做法, 几百 KB 的注释不值得解析。
const maxCommentBytes = 64 << 10

// commentInterest 判断一段注释里有没有值得解析的标记。
//
// 门槛必须便宜: 绝大多数注释是版权头、构建信息、分区说明,
// 里面一个标签都没有。先用两个 Contains 挡掉, 再动解析器。
func commentInterest(raw string) bool {
	if len(raw) < 8 || len(raw) > maxCommentBytes {
		return false
	}
	if !strings.Contains(raw, "<") {
		return false
	}
	for _, k := range []string{"href", "src", "action", "data-"} {
		if strings.Contains(raw, k) {
			return true
		}
	}
	return false
}

// commentDoc 把一段注释当 HTML 重新解析。
//
// 被注释掉的标记是一类很实在的入口线索: 上线前临时关掉的后台链接、
// 旧版导航、条件注释里给老 IE 的脚本 —— 它们指向的地址往往还活着,
// 而页面上再没有第二处提到过。HTML 解析器把注释整段当文本,
// 不重新解析就一个字都看不见。
// 返回值同 noscriptDoc (文档, 走了后备, 被截断)。
func commentDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	if !commentInterest(raw) {
		return nil, false, false
	}
	return parseDoc([]byte(raw))
}

// 下面这组是反方向的: 已经读出来的地址里, 哪些不该进抓取队列。
//
// 样式表、图标、字体、懒加载图片、pdf/zip 抓回来就是一堆读不出东西的字节,
// 却和页面一样占请求预算、占浏览器渲染名额, 还会把 ?v=3 这类缓存戳
// 登记成注入点。在提取这一层按标签和 rel 认, 比等到抓回来看 Content-Type
// 便宜 —— 而且不改 Pages() 的语义: 只是这些地址不再被当成页面收进去。

// liveAssetSuffixes 是 staticSuffixes 里"其实值得抓"的三个。
//
//	.js   抓回来会被当文本挖 (MinePaths), 模块预加载的分块就靠这条路被读到
//	.svg  可以是动态生成的, 直接访问时浏览器会执行里面的脚本, 是反射型的合法载体
//	.map  源码映射里是未压缩的源码, 挖出来的地址比压缩产物全
//
// 其余后缀 (.css .png .woff2 .pdf .zip ...) 才是死资源。
var liveAssetSuffixes = []string{".js", ".svg", ".map"}

// cacheBusterNames 是"纯缓存戳"的查询参数名 (小写, 精确匹配)。
//
// 静态后缀的地址 (.css/.png/.pdf ...) 带了查询串, 有两种完全不同的情形:
//
//	缓存戳  /a.css?v=3、/app.css?ver=6.2、/x.png?t=1690000000 —— 服务端根本不看这个参数,
//	        抓回来的还是同一个静态文件, 只会把 v 登记成一个永远不回显的注入点。这才是要省的。
//	真参数  /img/photo.jpg?w=100 (缩略图代理)、/files/report.pdf?dl=1、/css.php?theme=dark、
//	        163 的 cms-bucket .jpg?imageView&thumbnail=240x240、带签名的 pdf 下载地址 ——
//	        路径像静态文件, 背后其实是有参数的动态处理器。改动之前 (BEFORE) 抓、参数也测,
//	        整类丢掉就是覆盖面变小, 违反"不能负优化"。
//
// 所以只有"查询串里每一个参数名都是缓存戳"才当静态资源丢掉; 有任何一个不是缓存戳名字的就照旧收。
// 名单宁窄勿宽: 多放一个名字 = 多丢一类可能是真参数的地址; 少放一个 = 多发一个静态文件请求。
// 数值和名字由 TestCacheBusterNamesArePinned 钉死, 改动要连测试一起改。
var cacheBusterNames = map[string]bool{
	"v": true, "ver": true, "version": true, "rev": true, "revision": true, "build": true,
	"t": true, "ts": true, "time": true, "timestamp": true, "stamp": true, "mtime": true,
	"_": true, "cb": true, "cache": true, "cachebust": true, "cachebuster": true, "nocache": true,
	"bust": true, "hash": true, "r": true, "rnd": true, "random": true,
}

// stampTokenMaxLen 是"光秃秃的缓存戳" (没有等号的参数, 如 ?tls2fv、?1690000000、?v2、?1.2.3) 的最长长度。
// Drupal 的 css_js_query_string、老式的 style.css?20240101 都是这个形状: 一小段带数字的字母数字串。
// 四十个字符够装下 md5/sha1 的十六进制摘要 (32/40), 再长的不是缓存戳。
const stampTokenMaxLen = 40

// isStampToken 判断一个没有等号的查询参数是不是"光秃秃的缓存戳": 只由字母、数字、点、横线、下划线组成,
// 长度不超过 stampTokenMaxLen, 而且至少含一个数字。
// 至少含一个数字是关键: ?imageView、?download、?raw 这类纯字母的没等号参数是真的开关, 照旧收;
// 带数字的短串 (tls2fv、v2、20240101、a4feecea96fa) 在静态文件后面几乎只可能是版本戳。
func isStampToken(s string) bool {
	if s == "" || len(s) > stampTokenMaxLen {
		return false
	}
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return digit
}

// isCacheBusterParam 判断一个查询参数 (name 或 name=value 的 name 部分) 是不是纯缓存戳。
// hasValue 表示这个参数带等号: 没等号的按 isStampToken 认 (带数字的短串), 带等号的按名单认。
func isCacheBusterParam(name string, hasValue bool) bool {
	if strings.ContainsAny(name, "%+") {
		if dec, err := url.QueryUnescape(name); err == nil {
			name = dec
		}
	}
	name = strings.ToLower(name)
	if cacheBusterNames[name] {
		return true
	}
	return !hasValue && isStampToken(name)
}

// onlyCacheBusters 判断查询串 (不含 ?) 里是不是每个参数都是纯缓存戳。空查询串也算 (没有任何真参数)。
// 参数按 & 和 ; 切开: 老式的 ;分隔写法 (?v=3;theme=x) 里的 theme 不能被前面的 v 一起带过去。
func onlyCacheBusters(q string) bool {
	for q != "" {
		var seg string
		if i := strings.IndexAny(q, "&;"); i >= 0 {
			seg, q = q[:i], q[i+1:]
		} else {
			seg, q = q, ""
		}
		if seg == "" {
			continue
		}
		name, hasValue := seg, false
		if i := strings.IndexByte(seg, '='); i >= 0 {
			name, hasValue = seg[:i], true
		}
		if !isCacheBusterParam(name, hasValue) {
			return false
		}
	}
	return true
}

// assetPathQuery 把地址拆成 (路径部分, 查询串), 查询串不含 ? 也不含 # 之后的片段。
func assetPathQuery(p string) (path, query string) {
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i], p[i+1:]
	}
	return p, ""
}

// inertAssetPath 判断一个路径或地址是不是"抓回来也读不出东西"的静态资源。
// 后缀清单沿用 hasStaticSuffix, 免得两处各维护一份。
//
// 静态后缀且没有查询串 (或查询串里全是缓存戳, 见 cacheBusterNames) 才算; 带了真参数的
// (/img/photo.jpg?w=100、/files/report.pdf?dl=1) 背后可能是动态处理器, 不算 —— 见上。
func inertAssetPath(p string) bool {
	if !hasStaticSuffix(p) {
		return false
	}
	path, query := assetPathQuery(p)
	low := strings.ToLower(path)
	for _, s := range liveAssetSuffixes {
		if strings.HasSuffix(low, s) {
			return false
		}
	}
	return onlyCacheBusters(query)
}

// inertLinkRels 是 <link> 里 rel 明确说"这是个资源, 不是页面"的取值。
//
// 刻意没放 dns-prefetch 和 preconnect: 它们的 href 是主机根地址而不是资源文件,
// 单主机扫描里指向别的主机的会被作用域挡掉, 一个请求都不花; 剩下的是同一个
// 通配范围内的主机 —— 实测 sohu 首页的 dns-prefetch 里就有 mp.sohu.com,
// 是一整套独立应用。省下的请求可以忽略, 丢掉的却可能是一个主机。
var inertLinkRels = map[string]bool{
	"stylesheet": true, "icon": true,
	"apple-touch-icon": true, "apple-touch-icon-precomposed": true,
	"mask-icon": true,
}

// inertPreloadAs 是 preload/prefetch 的 as= 取值里, 指向媒体和样式资源的那几个。
// as=fetch/script/document/worker 或没写 as 的照旧要跟: 那些是接口、脚本和页面。
var inertPreloadAs = map[string]bool{
	"image": true, "font": true, "style": true,
	"video": true, "audio": true, "track": true,
}

// inertLink 判断一个 <link> 指向的是不是资源而不是页面。href 是它的原始取值。
//
// rel 是空格分隔的多值 ("shortcut icon"、"alternate stylesheet"),
// 按词拆开逐个判, 大小写不敏感。hreflang/canonical/alternate/amphtml/
// next/prev/manifest/search/shortlink/modulepreload 都不在这里, 照旧收。
//
// rel 说是资源还不够, 地址本身也得是静态文件才丢 (静态后缀, 且查询串里没有真参数):
// <link rel=stylesheet href="/css.php?theme=dark">、/StylesResources.axd?s=…、
// 163 的 combo 样式合并地址 (/??a.css,b.css)、没有后缀的 /favicon —— 路径上没有静态后缀的
// 是动态端点, 改动之前抓、参数也测, 不能因为 rel=stylesheet 就整类丢掉 (真实 24 页里有 9 条:
// 4 条 ASP.NET 的 StylesResources.axd、2 条京东的 combo 合并地址、3 条 fonts.googleapis.com/css)。
func inertLink(n *html.Node, href string) bool {
	rel, _ := attr(n, "rel")
	as, _ := attr(n, "as")
	as = strings.ToLower(strings.TrimSpace(as))
	relInert := false
	for _, tok := range strings.Fields(strings.ToLower(rel)) {
		if inertLinkRels[tok] {
			relInert = true
			break
		}
		if (tok == "preload" || tok == "prefetch") && inertPreloadAs[as] {
			relInert = true
			break
		}
	}
	if !relInert {
		return false
	}
	href = strings.TrimSpace(href)
	if !hasStaticSuffix(href) {
		return false
	}
	_, query := assetPathQuery(href)
	return onlyCacheBusters(query)
}

// mediaTag 判断这个标签是不是媒体元素。
// 它们身上的 data-* 地址 (data-src、data-original...) 是懒加载的媒体文件。
func mediaTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "img", "source", "video", "audio", "track", "picture":
		return true
	}
	return false
}

// 下面这组管 data-*-url (名字后缀规则) 的"名字"。
//
// 主闸是允许名单 (dataURLNameAllow): 名字里每个词都得是认得的只读/导航词才收, 认不出的整条跳过。
// 黑名单 (下面的 destructiveNameWords / dataActionWords / routeVerbTokens ……) 保留, 退居第二道闸 ——
// 黑名单永远列不完 (第三轮复审用 data-poweroff-url、data-refund-url、data-rollback-url 等八个名字证明:
// 改动之前一个 GET 都不发, 改动之后全发), 只能当补充, 不能当依据。
//
// 名字后缀规则放开了任意前缀, 名字里说什么就得认真看一眼:
//
//	破坏性的词  config.IsDangerous 只看地址的取值, 而 data-logoff-url=/Account/LogOff、
//	            data-remove-url=/cart/lines/7 这类取值里根本没有关键字 —— 页面自己在属性名里
//	            标明了"退出/删除", 爬虫却拿去 GET。基线里只有中性名字 (data-url、data-href ...)
//	            会被收, 这是名字后缀规则新开的一类请求, 必须在名字上再挡一道。
//	资源类的词  data-image-url、data-avatar-url、data-cdn-url 指向的是媒体和静态文件, 抓回来读不出东西,
//	            还会按文档顺序吃掉每页的名额, 把排在后面的 data-search-url 挤出去。
//
// 名字按 - 和 _ 拆成词逐个判; 被分隔符拆开的写法 (log-out、sign_out) 把相邻两个词拼回去再判一次。
// 只在名字后缀规则里用: 精确白名单 (data-url、data-href ...) 本身是中性名字, 不受影响。
// 挡错的代价只是少一个"基线本来就不会请求"的额外端点, 挡漏的代价是去 GET 一个破坏性地址,
// 所以词表宁宽勿窄。

// destructiveNameWords 是名字里整词命中就挡的破坏性词 (含直接拼在一起的 logoff/signout)。
// 短而容易做别的词一部分的 (drop/ban/kill/exit/reset/clear) 只做整词匹配:
// data-dropdown-url、data-banner-url、data-skill-url 都是正常名字。
var destructiveNameWords = map[string]bool{
	"logout": true, "logoff": true, "signout": true, "signoff": true,
	"delete": true, "remove": true, "destroy": true, "drop": true, "purge": true,
	"deactivate": true, "unsubscribe": true, "cancel": true, "revoke": true,
	"reset": true, "clear": true, "exit": true, "disable": true, "ban": true,
	"terminate": true, "uninstall": true, "unlink": true, "erase": true, "wipe": true, "kill": true,
	// 审查时探出来漏掉的同类说法: 退出、丢弃、清空、取消关注、中止
	"quit": true, "trash": true, "empty": true, "unfollow": true, "discard": true, "abort": true,
}

// destructiveNameStems 是够长、不会撞上正常词的破坏性词干, 词以它开头就挡:
// 覆盖 deleted/deleting/deletion、removed/removal、cancelled/cancellation、revocation、
// terminated/termination、disabled、erased/erasing 这些变形。
var destructiveNameStems = []string{
	"logout", "logoff", "signout", "signoff", "delet", "remov", "destroy", "purg",
	"deactivat", "unsubscri", "cancel", "revok", "revoc", "terminat", "uninstall",
	"unlink", "eras", "wipe", "disabl",
}

// assetNameWords 是名字里整词命中就挡的资源类词, 都是"这里放的是文件"的意思。
// 只做整词匹配 (加去掉复数 s 的形态), 不做词干: data-logon-url、data-photography-url
// 这类别的词不该被误伤。
var assetNameWords = map[string]bool{
	"image": true, "img": true, "thumb": true, "thumbnail": true, "avatar": true,
	"poster": true, "logo": true, "icon": true, "favicon": true, "photo": true,
	"picture": true, "pic": true, "video": true, "audio": true, "font": true,
	"css": true, "style": true, "stylesheet": true, "background": true, "bg": true,
	"cdn": true, "sprite": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true,
}

// dataActionWords 是 routeVerbTokens 之外、data-*-url 里常见的"点一下就改状态"的说法。
var dataActionWords = map[string]bool{
	"follow": true, "like": true, "unlike": true, "vote": true, "upvote": true, "downvote": true,
	"subscribe": true, "toggle": true, "share": true, "bookmark": true, "favorite": true,
	"favourite": true, "join": true, "leave": true, "block": true, "mute": true, "report": true,
}

// skippedNameWord 判断名字里的一个词是不是破坏性词或资源类词。
func skippedNameWord(w string) bool {
	if w == "news" { // news 是名词, 不是 new 的复数 (routeVerbTokens 里有 new)
		return false
	}
	single := strings.TrimSuffix(w, "s") // 复数: bans、icons、images
	if destructiveNameWords[w] || destructiveNameWords[single] || assetNameWords[w] || assetNameWords[single] {
		return true
	}
	// 状态改变动词: 跟取值路由用的是同一张表 (routeVerbTokens, 见 crawlgate.go)。
	// 管理后台正是拿 data-reboot-url、data-restore-url、data-install-url 这类属性装动作端点,
	// 而 config.IsDangerous 只认十几个关键词, 值里没有它们就放行了 —— 扫描器只读不写,
	// 名字自己说了"这是个动作"的就不该去 GET。
	if routeVerbTokens[w] || routeVerbTokens[single] || dataActionWords[w] || dataActionWords[single] {
		return true
	}
	for _, s := range destructiveNameStems {
		if strings.HasPrefix(w, s) {
			return true
		}
	}
	// 这三个词干足够长、不会出现在正常词里, 直接拼在别的词后面 (userlogout、forcesignout) 也要挡。
	// 短词 (drop、ban、kill、exit) 绝不能这样做: dropdown、banner、skill 都是好词。
	for _, s := range destructiveNameInfixes {
		if strings.Contains(w, s) {
			return true
		}
	}
	return false
}

// destructiveNameInfixes 是出现在词里任何位置都能确定是破坏性说法的长词干。
var destructiveNameInfixes = []string{"logout", "logoff", "signout"}

// skippedDataName 判断一个 data-* 属性名 (含 data- 前缀, 已小写或未小写都行)
// 是不是自己说了"这是破坏性操作"或"这是资源文件"。
func skippedDataName(key string) bool {
	name := strings.TrimPrefix(strings.ToLower(key), "data-")
	toks := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' })
	for i, t := range toks {
		if skippedNameWord(t) {
			return true
		}
		// log-out、sign_out、back-ground: 被分隔符拆开的写法, 拼回去再判一次
		if i+1 < len(toks) && skippedNameWord(t+toks[i+1]) {
			return true
		}
	}
	return false
}

// dataURLNameAllow 是名字后缀来源 (data-*-url ……) 里允许出现的词: 只读/导航/内容类的名词和修饰词。
//
// 名字去掉 data- 前缀和地址类后缀后, 按 - 和 _ 拆词, 每个词都必须在这里 (或是 v1/v2 这样的版本号词),
// 整条名字才被收; 有一个陌生词就整条跳过。放进来的标准: 这个词单独出现在 data-<词>-url 里时,
// 指向的几乎只可能是"读一个东西"的端点 (搜索、联想、列表、详情、分页、信息流、配置 JSON、购物车页 ……),
// 而不是"做一件事"的端点。凡是常常就是动作端点的名词/动词一律不放: order/checkout/payment (下单结算)、
// post/comment/review 单数 (发帖评论, 只放复数的列表)、sort/store (排序保存/存储)、reload/refresh (重载配置/刷新令牌)、
// login/signin/register/session/token/account (认证)、log/track/beacon (埋点上报)、share、
// upload/download/export/import、open/show/hide/toggle/close (界面开关)、complete/new/action/do。
// 拿不准的不放 —— 放少了只是少收一个 BEFORE 本来就不会请求的额外端点, 放多了是去 GET 一个有副作用的地址。
//
// 来源: 复审建议的只读词 (search、source、autocomplete、suggest、list、results、detail、view、load、fetch、more、
// items、filter) 加上真实页面 (24 页语料) 里见过的、值是路径的名字用到的词: gov.uk 的 data-source-url、
// data-ga4-search-url, 某零售站的 data-cmp-config-cart-url、data-cmp-config-mini-cart-url, 门户 的
// data-nlog-target-url、data-ie-url 和 data-band/blog/cafe/calendar/memo/facebook/twitter-url, 某站的 data-sdk-url。
// 语料里值不是路径的名字 (data-carousel-tiles-reload-url=null、data-use-short-url=on、
// data-geodis-obfuscated-url=base64) 本来就产不出链接, 不为它们放词。
// 带数字的词 (ga4) 逐个列出; v1/v2 这样的版本号词见 isVersionToken。
// 每个词都是小写、不含分隔符; 复数和单数分别列出 (不做自动去 s), 要放哪个形态是有意的选择。
// TestDataNameAllowlistIsClean 机械检查: 名单里的词不在任何动作/破坏性/资源类表里, 也不触发 config.IsDangerous。
var dataURLNameAllow = map[string]bool{
	// 检索、联想、翻页、取数
	"search": true, "suggest": true, "suggestion": true, "suggestions": true, "autosuggest": true,
	"autocomplete": true, "typeahead": true, "lookup": true, "query": true, "find": true,
	"fetch": true, "load": true, "get": true, "more": true, "next": true, "prev": true, "previous": true,
	"page": true, "pages": true, "paging": true, "pagination": true, "filter": true, "filters": true,
	"facet": true, "facets": true, "infinite": true, "scroll": true, "lazy": true, "async": true, "preview": true,
	// 列表、详情、结果
	"list": true, "lists": true, "results": true, "result": true, "detail": true, "details": true,
	"view": true, "item": true, "items": true, "entry": true, "entries": true, "quick": true,
	"advanced": true, "global": true, "site": true, "full": true,
	// 内容类名词
	"source": true, "sources": true, "src": true, "content": true, "contents": true, "data": true,
	"json": true, "html": true, "xml": true, "fragment": true, "partial": true, "template": true,
	"templates": true, "config": true, "configuration": true, "feed": true, "feeds": true, "stream": true,
	"news": true, "article": true, "articles": true, "posts": true, "story": true, "stories": true,
	"topic": true, "topics": true, "tags": true, "category": true, "categories": true,
	"product": true, "products": true, "catalog": true, "cart": true, "mini": true,
	"comments": true, "reviews": true, "related": true, "recommend": true, "recommended": true,
	"recommendation": true, "recommendations": true, "popular": true, "trending": true, "latest": true,
	"recent": true, "featured": true, "top": true, "history": true,
	// 导航、站点结构
	"menu": true, "nav": true, "navigation": true, "breadcrumb": true, "breadcrumbs": true, "sitemap": true,
	"tree": true, "map": true, "stores": true, "location": true, "locations": true, "locator": true,
	"event": true, "events": true, "schedule": true, "calendar": true, "home": true, "main": true,
	"help": true, "info": true, "about": true, "faq": true, "widget": true, "module": true,
	"component": true, "header": true, "footer": true, "sidebar": true,
	// 真实页面里见过的服务/组件/命名空间词 (门户 的服务入口和社交入口、Adobe 核心组件 cmp、GA4、
	// 门户 点击日志的 nlog 和 ie、第三方 sdk 加载页)。都是名词, 名字里带不出动作。
	"blog": true, "cafe": true, "band": true, "memo": true, "facebook": true, "twitter": true,
	"cmp": true, "ga": true, "ga4": true, "nlog": true, "ie": true, "sdk": true,
	// 接口形态的修饰词 (词本身不带动作含义)
	"ajax": true, "xhr": true, "remote": true, "rest": true, "service": true, "services": true,
	"api": true, "endpoint": true, "url": true, "uri": true, "href": true, "link": true, "links": true,
	"target": true, "base": true, "root": true, "public": true, "default": true, "common": true,
	"primary": true, "secondary": true,
}

// isVersionToken 认 v1、v2、v10 这样的接口版本号词: v 加一到三位数字。
func isVersionToken(t string) bool {
	if len(t) < 2 || len(t) > 4 || t[0] != 'v' {
		return false
	}
	for i := 1; i < len(t); i++ {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return true
}

// readOnlyDataName 判断名字 (已去掉 data- 前缀和地址类后缀) 里的每个词是不是都在允许名单里。
// 按 - 和 _ 拆词, 手工扫描、不分配; 空词 (连续分隔符) 忽略; 没有词的算通过 ——
// 名字里没有任何说法可挑, 取值照样要过 config.IsDangerous 等后面每一道闸。
func readOnlyDataName(stem string) bool {
	start := 0
	for i := 0; i <= len(stem); i++ {
		if i < len(stem) && stem[i] != '-' && stem[i] != '_' {
			continue
		}
		if i > start {
			if tok := stem[start:i]; !dataURLNameAllow[tok] && !isVersionToken(tok) {
				return false
			}
		}
		start = i + 1
	}
	return true
}

const (
	// maxRawTextDocs 是单个页面里 noframes / noembed / iframe 回退内容 / iframe srcdoc 这几种
	// "原始文本里的标记"最多重新解析几段; maxRawTextDocBytes 是每段的长度上限。
	// 和注释一样是笔小账 (commentBudget 取 40, 这里更少: 这几种构造本来就稀有), 不能让它变成大账。
	maxRawTextDocs     = 8
	maxRawTextDocBytes = 64 << 10
)

// rawTextDoc 把 noframes / noembed / iframe 回退内容 / iframe srcdoc 的文本当 HTML 重新解析。
//
// 前三者和 noscript 是同一回事: 解析器把内容当纯文本收着, 里面的 a / form 一个都不会变成节点,
// 老式 frameset 站点的整套无框架导航就藏在 noframes 里。srcdoc 是属性里装着的一整份内嵌文档。
// 先用长度和 '<' 两道便宜的检查挡掉绝大多数 (回退内容通常是一句纯文字 "您的浏览器不支持 iframe"), 再动解析器;
// 嵌套深度由调用处的 noscriptDepthCap 限制。
func rawTextDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	if len(raw) > maxRawTextDocBytes {
		return nil, false, false
	}
	return noscriptDoc(raw)
}
