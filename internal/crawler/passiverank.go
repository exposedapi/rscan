package crawler

import (
	"sort"
	"strings"
)

// 参数名与 XSS 的相关度打分。
//
// 为什么要打分: 归档里的端点数远超预算, 必然要丢掉一大批。实测 某科研站
// 归并出 2159 个不同端点, 按 800 的配额只能留三分之一。原来在"带参数"
// 这一档内部是按字典序排的 —— 等于随机取样, 留下哪 800 个全看参数名的首字母。
//
// 打分不增加任何请求, 只是把同样的配额花在更可能有回显的端点上。
// 这是纯粹的顺序改良, 丢的总数一条不变。
const (
	scoreEcho     = 6 // 值几乎一定会被打印到页面上
	scoreURL      = 5 // 值会进 href/src/跳转, URL 属性类漏洞的原料
	scoreTemplate = 4 // 值常被塞进模板或前端渲染
	scoreWeak     = 1 // 有参数总比没有强
)

// echoParams 是取值几乎必然出现在响应里的参数名。
//
// 搜索词、关键字、消息、标题这类, 应用不把它显示出来就没法工作,
// 所以回显概率极高 —— 而没有回显就谈不上反射型 XSS。
var echoParams = map[string]int{
	"q": scoreEcho, "query": scoreEcho, "search": scoreEcho, "keyword": scoreEcho,
	"keywords": scoreEcho, "s": scoreEcho, "wd": scoreEcho, "kw": scoreEcho,
	"term": scoreEcho, "text": scoreEcho, "msg": scoreEcho, "message": scoreEcho,
	"title": scoreEcho, "name": scoreEcho, "comment": scoreEcho, "content": scoreEcho,
	"error": scoreEcho, "err": scoreEcho, "info": scoreEcho, "tip": scoreEcho,
	"desc": scoreEcho, "description": scoreEcho, "label": scoreEcho,
}

// urlParams 是取值会被当作地址使用的参数名。
//
// 它们通向 URL 属性上下文和跳转 sink, 是另一条独立的利用路径。
var urlParams = map[string]int{
	"url": scoreURL, "uri": scoreURL, "redirect": scoreURL, "redirect_uri": scoreURL,
	"redirecturl": scoreURL, "next": scoreURL, "return": scoreURL, "returnurl": scoreURL,
	"returnto": scoreURL, "goto": scoreURL, "target": scoreURL, "dest": scoreURL,
	"destination": scoreURL, "continue": scoreURL, "back": scoreURL, "from": scoreURL,
	"jump": scoreURL, "jumpurl": scoreURL, "link": scoreURL, "src": scoreURL,
	"href": scoreURL, "callback": scoreURL, "cb": scoreURL, "jsonp": scoreURL,
	"referer": scoreURL, "referrer": scoreURL, "openerurl": scoreURL,
}

// templateParams 是取值常被交给模板或前端渲染的参数名。
var templateParams = map[string]int{
	"lang": scoreTemplate, "locale": scoreTemplate, "theme": scoreTemplate,
	"view": scoreTemplate, "tpl": scoreTemplate, "template": scoreTemplate,
	"tab": scoreTemplate, "page": scoreTemplate, "type": scoreTemplate,
	"mode": scoreTemplate, "style": scoreTemplate, "format": scoreTemplate,
	"sort": scoreTemplate, "filter": scoreTemplate, "category": scoreTemplate,
	"user": scoreTemplate, "username": scoreTemplate, "email": scoreTemplate,
}

// paramScore 给一个参数名打分。
//
// 认不出来的名字给 scoreWeak 而不是 0: 站点自造的参数名 (centerLatitude
// 这种) 一样可能有回显 —— 用户最初问的那个真漏洞正是这么一个名字。
// 名单只用来往前排, 不用来往外踢。
func paramScore(name string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return 0
	}
	if v, ok := echoParams[n]; ok {
		return v
	}
	if v, ok := urlParams[n]; ok {
		return v
	}
	if v, ok := templateParams[n]; ok {
		return v
	}
	// 后缀也算数: returnUrl、backUrl、imgSrc 这类拼出来的名字很常见。
	// 用切片而不是 map, 免得遍历顺序影响结果 —— 同一个名字每次必须得同一个分。
	for _, suf := range []string{"url", "uri", "link", "src", "href", "redirect", "callback"} {
		if len(n) > len(suf) && strings.HasSuffix(n, suf) {
			return scoreURL
		}
	}
	return scoreWeak
}

// endpointScore 给一个端点的全部参数打个总分。
//
// 取最高分而不是求和: 一个端点有十个无关参数, 不该排在带着 q 的那个前面。
// 参数个数只作为同分时的次要依据。
func endpointScore(names []string) int {
	best := 0
	for _, n := range names {
		if s := paramScore(n); s > best {
			best = s
		}
	}
	return best
}

// KnownParamNames 返回三张静态名单 (回显类、地址类、模板类) 里的全部参数名, 已排序。
// 它们本来就是"认得出的高价值名字"的来源, 并行 DOM 模式拿它们做片段探针的保留名单。
func KnownParamNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]int{echoParams, urlParams, templateParams} {
		for n := range m {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}
