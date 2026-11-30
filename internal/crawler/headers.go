package crawler

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// 响应头侦察。
//
// 补的是一条零成本的通路: 每个响应的头部都已经在手里了, 原先一个字节都没读。
//
// 最值钱的是 CSP。站点为了让自己的前端能跑, 必须把它调用的每一个主机
// 写进 connect-src / script-src / frame-src —— 那是一份应用自己写的、
// 权威的主机清单, 比任何被动数据源都准。实测 github.com 首页一个响应
// 就报出 api.github.com、uploads.github.com、collector.github.com、
// gist.github.com、github.githubassets.com。通配符扫描下这些全在范围内,
// 而且其中几个在证书透明日志和归档里未必查得到。
//
// 一个请求都不用多发。

// linkHeaderRe 取出 Link 头里尖括号中的地址。
var linkHeaderRe = regexp.MustCompile(`<([^>]{1,600})>`)

// cspSkipDirectives 是取值不是地址的指令。
//
// trusted-types 的取值是策略名 (default dompurify), report-to 的取值是
// 上报组名 —— 当成主机去访问纯属白费请求。
var cspSkipDirectives = map[string]bool{
	"sandbox": true, "report-to": true, "trusted-types": true,
	"require-trusted-types-for": true, "upgrade-insecure-requests": true,
	"block-all-mixed-content": true, "plugin-types": true, "referrer": true,
}

// maxHeaderURLs 是单个响应最多从头部采纳的地址数。
//
// 大站的 CSP 能列出上百个主机, 绝大多数是第三方统计和广告。
// 作用域检查会把它们全挡掉, 但先截一刀能省掉无谓的解析。
const maxHeaderURLs = 80

// MineHeaders 从响应头里挖出主机与端点。
//
// 只做解析和归一, 不做作用域判断 —— 授权范围是爬虫那一层的事。
func MineHeaders(base *url.URL, h http.Header) []string {
	if base == nil || h == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= maxHeaderURLs {
			return
		}
		u := headerURL(base, raw)
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}

	for _, key := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, v := range h.Values(key) {
			for _, src := range cspSources(v) {
				add(src)
			}
		}
	}

	// Link 头挂的是预加载和分页。rel=preload 的样式、脚本、字体不是入口,
	// 但 rel=alternate / canonical / next / prev 指向的是真页面。
	for _, v := range h.Values("Link") {
		for _, m := range linkHeaderRe.FindAllStringSubmatch(v, 40) {
			add(m[1])
		}
	}

	// 服务端下发的跳转。前端跟着走, 爬虫不跟就整条路断掉。
	for _, v := range h.Values("Refresh") {
		if u := refreshURL(v); u != "" {
			add(u)
		}
	}

	// WordPress 的 xmlrpc 入口直接写在头里, 是个实打实的端点。
	for _, v := range h.Values("X-Pingback") {
		add(v)
	}

	// 具体的跨源放行方 —— 站点主动承认的合作主机。* 没有信息量。
	for _, v := range h.Values("Access-Control-Allow-Origin") {
		if v != "*" {
			add(v)
		}
	}
	return out
}

// cspSources 从一条 CSP 取值里取出所有像地址的来源。
func cspSources(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ";") {
		fields := strings.Fields(part)
		if len(fields) < 2 {
			continue
		}
		if cspSkipDirectives[strings.ToLower(fields[0])] {
			continue
		}
		for _, tok := range fields[1:] {
			// 'self' 'none' 'unsafe-inline' 'nonce-xxx' 'sha256-xxx'
			if strings.HasPrefix(tok, "'") {
				continue
			}
			// data: blob: https: ws: —— 协议白名单, 不是主机
			if strings.HasSuffix(tok, ":") {
				continue
			}
			if tok == "*" || tok == "" {
				continue
			}
			// *.example.com 没指名道姓, 但顶级那个域通常是真的, 值得一试。
			//
			// 星号可能跟在协议后面 (https://*.example.com), 所以不能只剥开头 ——
			// 漏掉那种写法会造出一个 "*.example.com" 的假主机名, 解析不了,
			// 白白浪费一次请求, 而且在日志里看着像个真发现。
			tok = strings.Replace(tok, "://*.", "://", 1)
			tok = strings.TrimPrefix(tok, "*.")
			if strings.Contains(tok, "*") {
				continue // 星号在中间的 (a.*.b.com) 拼不出具体主机
			}
			out = append(out, tok)
		}
	}
	return out
}

// headerURL 把头部里的一个片段归一成绝对地址, 不像地址就返回空串。
func headerURL(base *url.URL, raw string) string {
	sameOrigin := base.Scheme + "://" + strings.ToLower(base.Host) // 主机名不分大小写, 两边都折小写再比
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 700 {
		return ""
	}
	// 头部里的裸主机没有协议, 补一个才解析得动。
	// 跟着页面自己的协议走 —— 站点上了 HTTPS, 它的兄弟主机通常也是。
	if !strings.Contains(raw, "//") && !strings.HasPrefix(raw, "/") {
		raw = base.Scheme + "://" + raw
	}
	abs := resolve(base, raw)
	if abs == "" {
		return ""
	}
	u, err := url.Parse(abs)
	if err != nil || u.Host == "" {
		return ""
	}
	// 主机名得像个主机名。CSP 里混着策略名 (default dompurify) 和哈希,
	// 这道检查是把它们挡在外面的那一道 —— 但只对"换了主机"的片段做。
	//
	// 同源路径不必过这一关: report-uri /csp-report 写的是本站的路径,
	// 主机就是当前这个。一视同仁地查会连本站一起毙掉 —— 实测按 IP 扫描时
	// 127.0.0.1 的顶级域是 "1", CSP 和 Link 头两条通路整个断掉。
	if sameOrigin != "" && u.Scheme+"://"+strings.ToLower(u.Host) == sameOrigin {
		if hasStaticSuffix(u.Path) {
			return ""
		}
		return abs
	}
	host := strings.ToLower(u.Hostname())
	if !hostLooksReal(host) {
		return ""
	}
	if specHosts[host] || hasStaticSuffix(u.Path) {
		return ""
	}
	return abs
}
