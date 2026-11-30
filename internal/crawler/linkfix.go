package crawler

import (
	"strings"
)

// 这个文件收的是"浏览器会跟、我们没跟"的链接写法, 以及"根本不是链接、不该跟"的几种东西。
// 都只是把页面字节里已经有的东西读得更像浏览器, 不产生新的请求家族:
// 每一条读出来的地址仍然要过 collect 的作用域、IsDangerous、端点签名去重和名额上限。

// stripURLWhitespace 删掉地址里所有的 Tab / 换行 / 回车。
//
// WHATWG URL 规范要求解析前删掉它们 (不是替换成空格), 浏览器照做: href="/a&#10;b" 就是 /ab。
// Go 的 url.Parse 碰到控制字符直接报错, 于是整条链接丢了 —— 手写的、从 Word 贴出来的长链接里
// 折行很常见。只在真有这三种字符时才多做一步 (绝大多数地址没有, 不分配)。
func stripURLWhitespace(s string) string {
	if !strings.ContainsAny(s, "\t\n\r") {
		return s
	}
	return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
}

// needsQueryEscape 判断查询串里的一个字节浏览器会不会编码 (WHATWG 的 special-query 编码集):
// C0 控制字符和空格、双引号、#、尖括号、单引号, 以及全部 >= 0x7F 的字节。
// '%' 不在里面: 已有的 %XX 原样保留, 不会被二次编码。
func needsQueryEscape(c byte) bool {
	return c <= 0x20 || c >= 0x7F || c == '"' || c == '#' || c == '<' || c == '>' || c == '\''
}

// encodeRawQuery 按浏览器的规则把查询串里不能裸写的字节编码成 %XX。
//
// 原来 RawQuery 原样保留: 裸空格发出去是 "GET /z?q=a b HTTP/1.1" 这种三段式请求行, 服务端直接回 400,
// 这一页就再也抓不到 (它的参数倒是登记了注入点, 但没有一次真请求); 裸的中文 / GBK 字节 / 尖括号 / 引号
// 严格的服务端 (新版 Tomcat) 同样会拒。浏览器一律编码, GBK 页面里的原始字节也只是变成 %XX。
// 已经是合法写法的查询串原样返回, 不分配。
func encodeRawQuery(q string) string {
	need := false
	for i := 0; i < len(q); i++ {
		if needsQueryEscape(q[i]) {
			need = true
			break
		}
	}
	if !need {
		return q
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(q) + 8)
	for i := 0; i < len(q); i++ {
		c := q[i]
		if needsQueryEscape(c) {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ---------------- 不带 data- 前缀的自定义地址属性 ----------------

// standardURLAttrs 是 HTML 本身定义的地址属性名: 它们有自己的处理路径 (或者故意不处理), 不归自定义属性这一档。
var standardURLAttrs = map[string]bool{
	"src": true, "href": true, "action": true, "formaction": true, "poster": true, "cite": true,
	"data": true, "manifest": true, "ping": true, "xmlns": true, "itemid": true, "longdesc": true,
	"background": true, "usemap": true, "profile": true, "codebase": true, "archive": true,
	"icon": true, "srcset": true, "imagesrcset": true, "itemtype": true, "ng-href": true, "ng-src": true,
}

// customStemAllow 是自定义地址属性名的"额外允许词": 在 dataURLNameAllow 之外, 语料里见过、
// 而且指向的是只读端点的词。现在只有一个:
//   - aria: 某门户首页 body 的 aria-url, 指向无障碍版页面。
//
// 刻意只放这一个。这一档没有 data- 前缀可以挑, 名字闸只能靠"认得才收"的允许名单:
// 光靠黑名单 (skippedDataName) 挡不住 buyurl / refundurl / poweroffurl 这类陌生动词 ——
// 第三轮复审拿 data-poweroff-url 一类名字证明过黑名单永远列不完, 自定义属性同理。
// request 曾经也在这里 (某门户首页 49 个广告位的 requesturl), 复审证明不能留: requesturl / request-url 在别的站点上
// 常常是动作端点 (/cart/clear、/user/follow/9), 同一个词在 data-request-url 里本来就不收, 这里也不收。
var customStemAllow = map[string]bool{"aria": true}

// customURLAttr 判断一个属性名是不是"不带 data- 前缀的自定义地址属性":
// requesturl、_src、_url、aria-url、lazy-src ……
//
// 形状: 不是 data-*、不是标准地址属性、不是事件处理器、名字里没有 ':@.[]()*' (框架绑定语法 :src / @click / v-bind.x / [src] / (click) / *ngIf),
// 以 url / uri / _src / -src 收尾, 且不是光秃秃的 url / uri。
// 名字闸有两道, 和 data-*-url 那一档同口径 (见 dataURLExtraAttr):
//
//	主闸  去掉后缀之后的名字, 每个词都得是允许词 (readOnlyDataName 的允许名单, 加 customStemAllow); 没有词 (_src、_url) 算通过;
//	次闸  skippedDataName: 破坏性 / 动作 / 资源类的词 (deleteurl、logouturl、logourl ……) 直接挡。
//
// 取值的闸 (looksLikePath、不是静态后缀) 在调用处。
func customURLAttr(key string) bool {
	return customURLAttrWith(key, customStemAllowed)
}

// customURLAttrWith 是 customURLAttr 的本体, 主闸 (名字词表判定) 由调用方给。
// 生产代码永远传 customStemAllowed; 测试传一个"什么都放行"的假主闸, 用来验证次闸自己还拦得住 (同 dataURLExtraAttrWith)。
func customURLAttrWith(key string, stemAllowed func(stem string) bool) bool {
	k := strings.ToLower(key)
	// 光秃秃的 url= / uri= 没有任何名字可挑: 不知道它指向什么, 不收。
	// (_url / _src 这类带下划线或连字符的写法词干也是空的, 但那是懒加载 / 数据源的惯用写法, 照旧通过名字闸。)
	if k == "url" || k == "uri" {
		return false
	}
	var stem string
	switch {
	case strings.HasSuffix(k, "_src"), strings.HasSuffix(k, "-src"):
		stem = k[:len(k)-4]
	case strings.HasSuffix(k, "url"), strings.HasSuffix(k, "uri"):
		stem = k[:len(k)-3]
	default:
		return false
	}
	if strings.HasPrefix(k, "data-") || standardURLAttrs[k] || eventHandlerAttr(k) || strings.ContainsAny(k, ":@.[]()*") {
		return false
	}
	stem = strings.TrimRight(stem, "-_")
	// 次闸看两遍: 整个名字 (用分隔符拆开的写法, 如 log-out-url), 以及去掉后缀的词干 (拼在一起的写法, 如 logourl 的 logo)。
	return stemAllowed(stem) && !skippedDataName("data-"+k) && !skippedDataName("data-"+stem)
}

// customValueExtraVerbs 是自定义属性这一档额外拦的动词, 补 routeVerbTokens 里没有的几个常见缩写。
var customValueExtraVerbs = map[string]bool{"close": true, "del": true, "rm": true, "shutdown": true, "poweroff": true}

// customValueHasVerb 判断自定义地址属性的取值路径里有没有"动作"词 (clear、close、disable ……)。
//
// 这一档 (requesturl、ajaxurl、_src ……) 是新收的来源, IsDangerous 只认 13 个英文关键词, 拦不住
// /cart/clear2、/account/close2、/panel/disable3 这类看着像动作的地址。名字闸只看属性名不看取值,
// 所以在取值的路径上再看一遍: 路径按字母段拆开 (数字也当分隔: clear2 → clear), 命中动词表就不收。
// 只管这一档,不动 data-*-url 那一档 (那是原版就有的行为)。宁可多拦: 这一档本来就是新增的,
// 多拦的地址在原版里同样没被抓过。
func customValueHasVerb(val string) bool {
	p := val
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if hasVerbToken(p) {
		return true
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if routeVerbTokens[tok] || dataActionWords[tok] || destructiveNameWords[tok] || customValueExtraVerbs[tok] {
			return true
		}
	}
	return false
}

// customStemAllowed 是 readOnlyDataName 的自定义属性版: 名字 (已去掉后缀) 里每个词都得在
// dataURLNameAllow、版本号词或 customStemAllow 里; 没有词 (_src、_url) 算通过。
func customStemAllowed(stem string) bool {
	for _, tok := range strings.FieldsFunc(stem, func(r rune) bool { return r == '-' || r == '_' }) {
		if !dataURLNameAllow[tok] && !isVersionToken(tok) && !customStemAllow[tok] {
			return false
		}
	}
	return true
}

// ---------------- 没渲染的模板占位符 ----------------

// looksPlaceholder 判断一个原始 href 是不是客户端模板没渲染 (或渲染失败) 留下的占位符:
// {{id}}、${link}、<%= url %>、undefined、null、NaN、[object Object]。
// 这些不是地址: 解析出来是 /undefined 或 /%7B%7Bid%7D%7D, 请求出去只会拿到 404, 还会在垃圾路径上登记一堆路径注入点。
func looksPlaceholder(raw string) bool {
	t := strings.TrimSpace(raw)
	if len(t) <= 15 { // 最长的 "[object Object]" 是 15 个字符
		switch strings.ToLower(t) {
		case "undefined", "null", "nan", "[object object]":
			return true
		}
	}
	// 绝大多数地址里没有这几个字符, 一遍扫描就放行
	if !strings.ContainsAny(t, "{}$<%") {
		return false
	}
	return strings.Contains(t, "{{") || strings.Contains(t, "}}") || strings.Contains(t, "${") ||
		strings.Contains(t, "<%") || strings.Contains(t, "%7B%7B") || strings.Contains(t, "%7b%7b")
}
