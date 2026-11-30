package crawler

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// 绝对地址挖掘。
//
// 补的是一整类看不见的端点: 前端写死的跨主机接口。
//
// jsPathRe 要求地址以 / 开头, 于是只要代码里写的是完整地址, 正则就不认。
// 实测四个真实打包产物, 每一个都有这种写法, 而且都带参数:
//
//	common.js (门户) https://isale.land.example.com/LCS/?SYAppType=pc&SYPageType=
//	                  https://m.stock.example.com/financeMember/agreement?returnUrl=
//	                  https://m.land.example.com/api/userAgreeStatus
//	title.js  (bns)   //ac.o2.example.com/php/show.php?loc_id=..&func_type=1&v=1&ran=
//	foot.js   (game)  //apps.game.example.com/cmc/cross?serviceId=
//
// 通配符扫描下这些主机全都在授权范围内, 而 returnUrl 这种参数正是重点。
// 字节早就下载回来了, 缺的只是一条认得出它们的规则。
//
// 协议相对写法 //host/path 一起认。老站点里这种写法比完整写法还常见 ——
// foot.js 里 13 条协议相对、6 条完整, title.js 里 8 条对 1 条。
//
// 规则里一个反斜杠都没有, 是刻意的: [.] 代替 \. , [0-9] 代替 \d ,
// [[:space:]] 代替 \s。这个项目在反斜杠上栽过 —— 多层编辑之间
// \\ 被吞成 \ , 字符类少一个右括号, 整条规则编译不过。
// 换成等价的写法就不依赖任何一层的转义了。
var jsAbsURLRe = regexp.MustCompile(
	`["']((?:https?:)?//(?:[A-Za-z0-9][A-Za-z0-9.-]{0,99}[.][A-Za-z]{2,24}|[0-9]{1,3}(?:[.][0-9]{1,3}){3})(?::[0-9]{2,5})?(?:/[^"'<>[:space:]]{0,300})?)["']`)

// specHosts 是规范和许可证地址的主机, 不是端点。
//
// 这些在压缩产物里出现得极其频繁 —— XML 命名空间 (w3.org/2000/svg)、
// 结构化数据 (schema.org)、许可证头 (opensource.org)。不排掉的话,
// 每个用了 SVG 的脚本都会先吐出一条 w3.org, 把名额占掉。
var specHosts = map[string]bool{
	"w3.org": true, "www.w3.org": true, "schema.org": true, "www.schema.org": true,
	"purl.org": true, "xmlns.com": true, "ns.adobe.com": true, "json-schema.org": true,
	"gmpg.org": true, "creativecommons.org": true, "www.gnu.org": true,
	"opensource.org": true, "spdx.org": true, "example.com": true,
	"www.example.com": true, "example.org": true, "localhost": true,
}

// 单个脚本里绝对地址的名额。
//
// 跟 maxPathsPerScript 分开算, 这是有意的: 两边共用一个名额的话,
// 一个挂了几十个 CDN 的脚本会把相对路径的名额挤光 —— 那就是拿新能力
// 换掉旧能力, 净收益可能是负的。分开算, 原有产出一条都不会少。
const (
	maxAbsURLsPerScript      = 60
	maxAbsEndpointsPerScript = 40
)

// absURLSkip 判断一个绝对地址值不值得留。
func absURLSkip(raw string) bool {
	u, err := url.Parse(absScheme(raw))
	if err != nil || u.Host == "" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if specHosts[host] {
		return true
	}
	// 主机名里带模板占位符的是拼出来的, 不是真地址
	if strings.ContainsAny(host, "$%{}+ ") {
		return true
	}
	// CSP 里混着策略名和哈希, 这道检查是把它们挡在外面的那一道
	if !hostLooksReal(host) {
		return true
	}
	return hasStaticSuffix(u.Path)
}

// hostLooksReal 判断一个主机名像不像真主机。
//
// 两类算数: 有字母顶级域的域名, 以及 IP 地址。
//
// IP 必须放行, 不是为了测试方便 —— 脚本里写死的内网地址恰恰是最值钱的
// 侦察线索之一, 一条 http://10.x.x.x/api 说明存在一个外面看不到的内部服务。
// 初稿的"顶级域必须是字母"一刀切掉了这一整类, 连带把按 IP 扫描的场景
// 也弄坏了: CSP 里的同源路径在 127.0.0.1 上全被判成"不像主机"。
func hostLooksReal(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	i := strings.LastIndexByte(host, '.')
	if i <= 0 || i == len(host)-1 {
		return false
	}
	// 顶级域是数字的, 是版本号或者被截断的 IP 片段
	return host[i+1] < '0' || host[i+1] > '9'
}

// absScheme 给协议相对地址补上一个协议, 好让 url.Parse 能解析。
func absScheme(raw string) string {
	if strings.HasPrefix(raw, "//") {
		return "https:" + raw
	}
	return raw
}

// MineAbsURLs 从一段脚本或 JSON 文本里挖出绝对地址与协议相对地址。
//
// 只做清洗, 不做作用域判断 —— 授权范围是爬虫那一层的事,
// 这里保持纯函数好测。
func MineAbsURLs(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range jsAbsURLRe.FindAllStringSubmatch(js, 1200) {
		raw := m[1]
		if seen[raw] || absURLSkip(raw) {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
		if len(out) >= maxAbsURLsPerScript {
			break
		}
	}
	return out
}

// MineAbsEndpoints 挖出"绝对地址端点 + 它接受的参数"。
//
// 和 MineEndpoints 是同一套判据, 只是认的是完整地址。参数有两个来源:
// 地址字面量自带的查询串, 以及紧随其后那段拼接代码里的 "&name=" 片段 ——
// 前端拼 URL 时参数名常常只出现在后半截。
func MineAbsEndpoints(js string) []MinedEndpoint {
	locs := jsAbsURLRe.FindAllStringSubmatchIndex(js, 1200)
	if len(locs) == 0 {
		return nil
	}

	// 先按路径归并再截断, 顺序不能反。
	//
	// 实测 bing.html: 40 个名额里 go.microsoft.com/fwlink 一处就占了 4 个,
	// isale.land.example.com/LCS 占 3 个 —— 同一个端点在页面上出现几十次是常态。
	// 先截断的话, 名额全被重复项吃掉, 后半页的端点一个都进不来。
	idx := map[string]int{}
	var out []MinedEndpoint
	for k, loc := range locs {
		lit := js[loc[2]:loc[3]]
		if absURLSkip(lit) {
			continue
		}
		path, params := splitPathQuery(lit)
		if path == "" {
			continue
		}
		params = append(params, paramsInWindow(js, loc[1], windowEnd(js, loc[1], locs, k))...)
		params = dedupeStrings(params)
		if len(params) == 0 || allAssetParams(params) {
			continue
		}
		if i, ok := idx[path]; ok {
			out[i].Params = dedupeStrings(append(out[i].Params, params...))
			continue
		}
		if len(out) >= maxAbsEndpointsPerScript {
			continue
		}
		idx[path] = len(out)
		out = append(out, MinedEndpoint{Path: path, Params: params})
	}
	return out
}

// assetParams 是图片/资源变换接口的旋钮。
//
// 这些不是应用入口, 是 CDN 的缩放参数。实测 bing.html: 40 个名额里
// 有 25 个被 cdn-dynmedia-1.microsoft.com/is/image/... 这类地址占掉,
// 每一条的参数都是 resMode,op_usm,wid,hei,qlt,fmt,fit —— 全是缩放旋钮。
// 这类地址没有扩展名, hasStaticSuffix 拦不住, 只能从参数形态上认。
// 表里只留形态上毫不含糊的缩放旋钮。差点就写宽了: 初稿里放了 q、w、h、
// size、format —— 而 q 是全世界最常见的搜索参数, 一个 ?q= 的搜索接口
// 会被这条规则当成图片直接丢掉。那不是降噪, 是把最值钱的端点滤掉了。
var assetParams = map[string]bool{
	"wid": true, "hei": true, "qlt": true, "fmt": true, "fit": true,
	"resmode": true, "op_usm": true, "op_sharpen": true, "op_brightness": true,
	"op_contrast": true, "dpr": true, "bgc": true,
}

// minAssetParams 是触发这条规则所需的最少参数个数。
//
// 再加一道保险。图片变换地址上的旋钮从来都是成串出现的 ——
// 实测那批全是七个 (resMode,op_usm,wid,hei,qlt,fmt,fit)。
// 要求至少三个, 单参数端点就绝不会被误杀。
const minAssetParams = 3

// allAssetParams 判断一个端点的参数是不是全都是资源变换旋钮。
//
// 要求"全都是"而不是"含有": 只要有一个参数不在表里, 就说明这个地址
// 还接受别的东西, 那就值得留下。宁可多留 —— 漏掉一个真端点的代价,
// 比多探一个图片地址大得多。
func allAssetParams(params []string) bool {
	if len(params) < minAssetParams {
		return false
	}
	for _, p := range params {
		if !assetParams[strings.ToLower(p)] {
			return false
		}
	}
	return true
}

// windowEnd 算出关联参数时向后扫描的终点: 一个固定窗口, 但不越过下一个地址字面量。
func windowEnd(js string, from int, locs [][]int, k int) int {
	end := from + endpointParamWindow
	if k+1 < len(locs) && locs[k+1][0] < end {
		end = locs[k+1][0]
	}
	if end > len(js) {
		end = len(js)
	}
	return end
}

// paramsInWindow 在一段代码里找形如 "&name=" 的参数片段。
func paramsInWindow(js string, from, end int) []string {
	if end <= from {
		return nil
	}
	var out []string
	for _, m := range paramFragRe.FindAllStringSubmatch(js[from:end], 12) {
		out = append(out, m[1])
	}
	return out
}
