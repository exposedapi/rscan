// Package deepcrawl 补的是"从一个地址往下走不动"的问题。
//
// rscan 的爬虫是广度优先的, 页面上写着的 <a href> 它都能跟到底。
// 但有一整类地址**根本不在 HTML 里**, 页面上一个链接都没有:
//
//	单页应用的路由     /#/admin/users —— 服务端永远看不到 # 后面的东西, 爬虫也看不到
//	分页的下一页       /list?page=2 —— 页面上只有"下一页"按钮, 没有 href
//	JSON 接口返回的地址  {"next":"/api/list?page=2","items":[{"url":"/d/1"}]}
//	接口版本与字段     /api/v2/... 只出现在脚本里的一次拼接中
//
// 这些地址的共同点是: **必须真的发一次请求才拿得到**。所以这个包做的
// 就是在引擎之外单独跑一小轮"拉取 -> 挖 -> 再拉取"的循环, 把挖到的东西
// 当作种子喂回给引擎。引擎本身一行不改, 它只是拿到了更多入口。
//
// 三层闸门:
//
//  1. **轮数。** 默认两层, 且第二层不再递归 —— 扩张性爬取是唯一一种
//     "请求量随页面内容爆炸"的环节, 不设层数上限的话一个无限翻页的
//     列表页就能把预算吃光。
//
//  2. **翻页确认。** 顺手试 ?page=2 是有价值的 (分页链接常常是 JS 生成的),
//     但试之前必须先确认第 2 页的**内容真的不一样** —— 很多站点对超范围的
//     页码返回第一页的内容, 不确认就会把同一个页面登记几十次,
//     白白吃掉注入点配额。
//
//  3. **同源。** 挖出来的地址必须与当前页面同源, 跨源的一律丢掉。
package deepcrawl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// Options 控制扩张性爬取。
type Options struct {
	// Seeds 是起始地址。
	Seeds []string
	// Budget 是本次最多发多少请求。
	Budget int
	// Depth 是扩张层数 (1 或 2)。
	Depth int
	// Concurrency 是并发数。
	Concurrency int
	// MaxFetch 是最多取回多少个页面来分析。
	MaxFetch int
	// PagesPerHost 是单个主机最多取回多少个页面, 0 表示不限。
	PagesPerHost int
	// PageProbe 为真时对带分页参数的地址顺手试下一页。
	PageProbe bool
	// PageProbeMax 是每个地址最多往后试几页。
	PageProbeMax int
	// OnFetch 每取回一个页面回调一次。图形界面靠它推动进度; 命令行不设置, 行为不变。
	OnFetch func(done int)
}

// Stats 是一次扩张的战果。
type Stats struct {
	Fetched int
	// Found 是挖出来的新地址数。
	Found int
	// Pages 是翻页确认出来的新页面数。
	Pages int
	// Hash 是挖出来的前端路由数。
	Hash int
	// API 是挖出来的接口地址数。
	API       int
	BudgetHit bool
}

// Result 是一次扩张的产出。
type Result struct {
	// URLs 是可以直接当成新种子喂给引擎的地址。
	URLs []string
	// HashRoutes 是 # 后面的前端路由 (单独列出, 它们要走 DOM 检测)。
	HashRoutes []string
	// APIs 是挖出来的接口地址。
	APIs []string
	// Pages 是翻页确认过的新页面地址。
	Pages []string
	Stats Stats
}

// Run 跑一轮扩张性爬取。
func Run(ctx context.Context, cfg *config.Config, cli *httpx.Client, opt Options, logf func(string, ...any)) *Result {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	res := &Result{}
	if len(opt.Seeds) == 0 {
		return res
	}
	if opt.Budget <= 0 {
		opt.Budget = 1 << 30
	}
	if opt.Concurrency < 1 {
		opt.Concurrency = 6
	}
	if opt.Depth < 1 {
		opt.Depth = 1
	}
	if opt.Depth > 2 {
		opt.Depth = 2
	}
	if opt.MaxFetch <= 0 {
		opt.MaxFetch = 200
	}
	if opt.PageProbeMax <= 0 {
		opt.PageProbeMax = 3
	}

	var (
		mu        sync.Mutex
		seen      = map[string]bool{}
		hostFetch = map[string]int{}
		budget    = opt.Budget
	)

	frontier := make([]string, 0, len(opt.Seeds))
	for _, s := range opt.Seeds {
		if !cfg.InScope(s) || cfg.IsDangerous(s) {
			continue
		}
		if !seen[s] {
			seen[s] = true
			frontier = append(frontier, s)
		}
	}

	for depth := 1; depth <= opt.Depth && ctx.Err() == nil; depth++ {
		if len(frontier) == 0 {
			break
		}
		if len(frontier) > opt.MaxFetch-len(res.URLs) && len(res.URLs) > 0 {
			frontier = frontier[:opt.MaxFetch]
		}
		logf("深度扩张: 第 %d 层, %d 个地址", depth, len(frontier))

		type pageResult struct {
			src   string
			body  string
			ctype string
			ok    bool
		}
		work := make(chan string, opt.Concurrency*2)
		results := make(chan pageResult, opt.Concurrency*2)
		var wg sync.WaitGroup

		for i := 0; i < opt.Concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for target := range work {
					if ctx.Err() != nil {
						continue
					}
					mu.Lock()
					if budget <= 0 {
						res.Stats.BudgetHit = true
						mu.Unlock()
						continue
					}
					budget--
					if h := hostOf(target); opt.PagesPerHost > 0 && hostFetch[h] >= opt.PagesPerHost {
						mu.Unlock()
						continue
					} else if opt.PagesPerHost > 0 {
						hostFetch[h]++
					}
					mu.Unlock()

					resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
					if err != nil || resp == nil || resp.Blocked {
						continue
					}
					// 只分析有正文、且体积不至于离谱的响应。
					if len(resp.Body) == 0 || len(resp.Body) > 6<<20 {
						continue
					}
					results <- pageResult{src: resp.URL, body: resp.Text(), ctype: strings.ToLower(resp.ContentType), ok: true}
				}
			}()
		}
		go func() {
			for _, f := range frontier {
				work <- f
			}
			close(work)
		}()

		var next []string
		var collected []pageResult
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()

		// 把结果收齐: 收完再统一挖掘, 避免边挖边发牌把深度搞乱。
		go func() {
			for r := range results {
				collected = append(collected, r)
			}
		}()

		<-done
		close(results)
		// 收集协程在 results 关闭、读空之后自己退出, 这里不必再等它。

		for _, p := range collected {
			res.Stats.Fetched++
			if opt.OnFetch != nil {
				opt.OnFetch(res.Stats.Fetched)
			}
			if len(res.URLs) < opt.MaxFetch {
				res.URLs = append(res.URLs, p.src)
			}
			found, hashes, apis := mine(p.src, p.body)
			mu.Lock()
			for _, u := range found {
				if seen[u] || !cfg.InScope(u) || cfg.IsDangerous(u) {
					continue
				}
				seen[u] = true
				res.Stats.Found++
				if depth < opt.Depth {
					next = append(next, u)
				}
			}
			for _, h := range hashes {
				if seen[h] {
					continue
				}
				seen[h] = true
				res.HashRoutes = append(res.HashRoutes, h)
				res.Stats.Hash++
			}
			for _, a := range apis {
				if seen[a] || !cfg.InScope(a) {
					continue
				}
				seen[a] = true
				res.APIs = append(res.APIs, a)
				res.Stats.API++
			}
			mu.Unlock()

			// 翻页探测: 只对第一层做, 且只对带查询串的地址做。
			if opt.PageProbe && depth == 1 && ctx.Err() == nil {
				if pages, ok := probePagination(ctx, cfg, cli, p.src, p.body, opt, &budget, &mu); ok {
					for _, pg := range pages {
						if seen[pg] {
							continue
						}
						seen[pg] = true
						res.Pages = append(res.Pages, pg)
						res.Stats.Pages++
						next = append(next, pg)
					}
				}
			}
		}

		// 翻页探测和 hash 路由本身就是新种子, 一并喂回。
		res.URLs = append(res.URLs, res.Pages...)
		res.URLs = append(res.URLs, res.HashRoutes...)
		res.URLs = append(res.URLs, res.APIs...)

		frontier = next
		if res.Stats.BudgetHit {
			break
		}
		if len(res.URLs) >= opt.MaxFetch {
			break
		}
	}

	res.URLs = dedupe(res.URLs)
	res.HashRoutes = dedupe(res.HashRoutes)
	res.APIs = dedupe(res.APIs)
	res.Pages = dedupe(res.Pages)
	logf("深度扩张: 取回 %d 个页面, 挖出 %d 个新地址 (翻页 %d, 前端路由 %d, 接口 %d)",
		res.Stats.Fetched, res.Stats.Found+res.Stats.Pages, res.Stats.Pages, res.Stats.Hash, res.Stats.API)
	return res
}

// ---- 挖掘 ----

var (
	// JSON 里以 / 开头的地址值。
	jsonPathRe = regexp.MustCompile(`"([^"]{0,40})"\s*:\s*"(/[A-Za-z0-9_\-./?=&%\[\]]{2,300})"`)
	// JSON 里形如 "url":"http(s)://..." 的绝对地址。
	jsonAbsRe = regexp.MustCompile(`"([^"]{0,40})"\s*:\s*"(https?://[^"\s]{4,300})"`)
	// 前端路由: 匹配 "#/..." 与 "#!/..."。
	//
	// 刻意不在这里区分"它是 href 属性还是普通字符串": 两种来源的路由都值得跟,
	// 而带上引号类前缀的写法 (["']|href\s*=\s*["']) 在 Go 的 RE2 里
	// 组合起来很容易写出一个静默不匹配的模式 —— 早先那一版就是这样,
	// 编译通过、跑起来一条都匹配不到。窄一点但确定的规则更可靠。
	hashRouteRe = regexp.MustCompile(`#!?/[A-Za-z0-9_\-./:?=&%\[\]]{1,200}`)
	// JS 里的路由表: path: "/x" / path:"/x/:id"。
	routeTableRe = regexp.MustCompile(`(?i)\bpath\s*:\s*["'` + "`" + `](/?[A-Za-z0-9_\-./:]{1,160})["'` + "`" + `]`)
	// 接口地址: 带 /api/ 之类前缀的字符串字面量。
	apiLiteralRe = regexp.MustCompile(`["'` + "`" + `](/(?:api|rest|graphql|service|services|v[0-9]+|rpc|data|json)[A-Za-z0-9_\-./{}:]{0,200})["'` + "`" + `]`)
	// Next.js 的 __NEXT_DATA__ 载荷里带的构建 ID。
	nextDataRe = regexp.MustCompile(`"buildId"\s*:\s*"([^"]{1,80})"`)
)

// mine 从一个响应里挖出值得跟进的地址。
//
// 返回: 普通地址 (页面/接口)、前端路由 (hash)、以及明确的接口地址。
func mine(src, body string) (urls, hashes, apis []string) {
	base, err := url.Parse(src)
	if err != nil {
		return nil, nil, nil
	}
	if len(body) > 2<<20 {
		body = body[:2<<20]
	}
	seen := map[string]bool{}
	accept := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			return ""
		}
		low := strings.ToLower(raw)
		for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:", "about:"} {
			if strings.HasPrefix(low, p) {
				return ""
			}
		}
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		abs := base.ResolveReference(u)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return ""
		}
		if !strings.EqualFold(abs.Host, base.Host) {
			return ""
		}
		if inert(abs.Path) {
			return ""
		}
		return abs.String()
	}

	// 1. HTML 里的 a/link/iframe。
	if strings.Contains(body, "<") {
		for _, l := range htmlLinks(body) {
			if abs := accept(l); abs != "" && !seen[abs] {
				seen[abs] = true
				urls = append(urls, abs)
			}
		}
	}

	// 2. JSON 里的路径值。键名带 url/link/href/next/page 的优先 ——
	//    一个 JSON 响应里几十个字符串值大半是枚举和文案, 全收进来是噪声。
	for _, m := range jsonPathRe.FindAllStringSubmatch(body, 300) {
		key, val := strings.ToLower(m[1]), m[2]
		if !linkishKey(key) && !strings.Contains(val, "=") {
			// 键名不像地址、值里也没有查询串的, 只收一层以内的短路径。
			if strings.Count(strings.Trim(val, "/"), "/") > 2 {
				continue
			}
		}
		if abs := accept(val); abs != "" && !seen[abs] {
			seen[abs] = true
			urls = append(urls, abs)
		}
	}
	for _, m := range jsonAbsRe.FindAllStringSubmatch(body, 100) {
		if !linkishKey(strings.ToLower(m[1])) {
			continue
		}
		if abs := accept(m[2]); abs != "" && !seen[abs] {
			seen[abs] = true
			urls = append(urls, abs)
		}
	}

	// 3. 前端路由 (hash)。服务端永远看不到 # 后面的东西, 但浏览器里
	//    那是一条完整的路由 —— 单页应用的后台入口全在这里。
	//
	// 规范化: 把开头的 # 和 ! 逐个剥掉, 剩下的必须是一个以 / 开头的路径。
	// 三种写法都要认: "#/x"(普通 hash 路由)、"#!/x"(hashbang)、"#!x"。
	// 这里踩过一次坑: 用 TrimPrefix(raw, "!") 去剥, 而 match 出来的是
	// "#!/admin/users" —— ! 在左边第二个位置, 前缀剥法对它无效,
	// 结果整条规则静默失效, 一条路由都收不到。
	for _, raw := range hashRouteRe.FindAllString(body, 200) {
		h := raw
		for len(h) > 0 && (h[0] == '#' || h[0] == '!') {
			h = h[1:]
		}
		if !looksLikeRoute(h) {
			continue
		}
		// 登记的地址用 origin + 路由路径, 不再带 "#":
		// 单页应用的服务端通常对任意路径返回同一个应用外壳 (history fallback),
		// 这样登记出来的地址普通抓取器能直接请求, DOM 检测层也能打开。
		// 带 "#" 的地址服务端看不到, 送进抓取队列只会白跑一趟。
		abs := base.Scheme + "://" + base.Host + h
		if !seen[abs] {
			seen[abs] = true
			hashes = append(hashes, abs)
		}
	}
	// 3b. 路由表里的 path: "/x"。
	//
	// 前端框架的路由表是"这个应用有哪些页面"最完整的一份清单,
	// 而它在 HTML 里一个链接都不体现 —— 导航是 JS 渲染出来的。
	//
	// 三条规则:
	//   /dashboard       普通路由, 直接收;
	//   /profile/:id     模板路由不能直接访问, 但去掉参数之后的前缀
	//                    (/profile/) 就是一个真实存在的目录, 收前缀;
	//   /a/*、/a/(x|y)   通配与分组语法不是真实路径, 丢掉。
	//
	// 这一条踩过坑: 早先的判定写成 "有冒号就砍前缀, 没冒号就跳过",
	// 于是 /dashboard、/settings 这类最普通的页路由被整条跳过 ——
	// 一个应用有几个页面这件事, 扫描器一个都不知道。
	for _, m := range routeTableRe.FindAllStringSubmatch(body, 200) {
		p := m[1]
		if !strings.HasPrefix(p, "/") {
			continue
		}
		if i := strings.IndexByte(p, ':'); i > 1 {
			p = p[:i]
		}
		if strings.ContainsAny(p, "*()") {
			continue
		}
		if abs := accept(p); abs != "" && !seen[abs] {
			seen[abs] = true
			urls = append(urls, abs)
		}
	}

	// 4. 接口地址字面量。这些是脚本里的 /api/... 常量, 页面上一个链接都没有。
	for _, m := range apiLiteralRe.FindAllStringSubmatch(body, 200) {
		p := m[1]
		// 带 {占位符} 的模板接口: 把占位符换成一个数字试一次, 路径本身是有价值的。
		if strings.Contains(p, "{") {
			p = placeholderRe.ReplaceAllString(p, "1")
		}
		if abs := accept(p); abs != "" {
			if !seen[abs] {
				seen[abs] = true
				apis = append(apis, abs)
			}
		}
	}

	// 6. Next.js 的构建产物: /_next/data/<buildId>/<path>.json 里是页面的数据,
	//    而路由表就在这些 json 的键里。
	for _, m := range nextDataRe.FindAllStringSubmatch(body, 4) {
		id := m[1]
		if id == "" {
			continue
		}
		u := base.Scheme + "://" + base.Host + "/_next/data/" + id + "/index.json"
		if !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	return urls, hashes, apis
}

var placeholderRe = regexp.MustCompile(`\{[^}]{0,40}\}`)

// looksLikeRoute 判断一段 "#..." 是不是前端路由, 而不是页面内锚点。
//
// 判据: 以 / 开头 (路由), 或者以 !/ 开头 (hashbang 写法)。
// #section、#top 这类锚点不算 —— 它们不改变应用状态, 打开也没有新内容。
func looksLikeRoute(h string) bool {
	if !strings.HasPrefix(h, "/") {
		return false
	}
	// 单个斜杠本身不是路由。
	return len(h) > 1
}

// linkishKey 判断一个 JSON 键名像不像装地址的。
var linkKeys = []string{"url", "uri", "link", "href", "next", "prev", "previous",
	"page", "path", "target", "redirect", "action", "endpoint", "src", "source",
	"canonical", "permalink", "location", "download", "file", "image", "avatar"}

func linkishKey(k string) bool {
	for _, w := range linkKeys {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}

// htmlLinks 取 HTML 里的可跟进地址。
func htmlLinks(body string) []string {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			for _, a := range n.Attr {
				switch strings.ToLower(a.Key) {
				case "href", "src", "action", "data-url", "data-href", "content":
					if v := strings.TrimSpace(a.Val); v != "" && len(v) < 500 {
						out = append(out, v)
					}
				}
			}
			// <script> 里的路由与接口: 单独走 mine 的正则, 这里不重复处理。
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// inert 判断路径是不是静态资源。
var inertExts = []string{".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
	".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".webp", ".avif"}

func inert(p string) bool {
	low := strings.ToLower(p)
	for _, e := range inertExts {
		if strings.HasSuffix(low, e) {
			return true
		}
	}
	return false
}

// ---- 翻页 ----

// 分页参数名。只收那些语义明确是"第几页"的 —— type/op/view 这类
// 由取值决定处理器的参数不算, 它们由 rscan 自己的取值路由闸门处理。
var pageParams = []string{"page", "pageNo", "page_no", "pageNum", "page_num",
	"pageIndex", "pageindex", "pageId", "p", "pn", "pg", "offset", "start",
	"from", "skip", "current", "curPage", "curpage", "pageno", "pageNumber"}

// probePagination 对一个地址试后面几页。
//
// 两种情况都要处理, 少一种就漏掉一整类站点:
//
//	地址里已经有分页参数 (?page=1) —— 直接把取值往后推;
//	地址里没有分页参数 —— 翻页控件是 JS 生成的, 页面上只有个按钮,
//	  链接里一个参数都没有。这时先确认"这个页面看起来像列表"
//	  (页面上有翻页痕迹), 再自己拼上 ?page=2 去试。
//
// 第二种情况不确认就直接拼参数会很浪费: 大部分页面根本不接受分页参数,
// 拼上去只会拿到同一份内容, 白白花掉三个请求。
//
// 试之前还必须确认"第 2 页的内容真的和第一页不一样"。很多站点对超出范围的
// 页码直接返回第一页, 不确认的话会把同一个页面登记几十次 ——
// 那不只是浪费请求, 还会把注入点配额吃光, 让真正的新端点登记不进来。
func probePagination(ctx context.Context, cfg *config.Config, cli *httpx.Client, src, body string, opt Options, budget *int, mu *sync.Mutex) ([]string, bool) {
	u, err := url.Parse(src)
	if err != nil {
		return nil, false
	}
	q := u.Query()
	name := ""
	cur := 0
	for _, p := range pageParams {
		if v, ok := q[p]; ok && len(v) > 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(v[0])); err == nil {
				name, cur = p, n
				break
			}
		}
	}
	if name == "" {
		// 地址里没有分页参数: 只有在这个页面确实像列表时才值得自己拼一个。
		if !looksPaged(body) {
			return nil, false
		}
		name, cur = "page", 1
	}
	// 页码不在第一页的地址不试: 它的"下一页"多半已经被别的地址覆盖了,
	// 从这里往后展开只会重复。
	if cur > 1 {
		return nil, false
	}

	baseLen := len(body)
	baseSkeleton := skeleton(body)
	var out []string
	for i := 1; i <= opt.PageProbeMax; i++ {
		if ctx.Err() != nil {
			return out, true
		}
		mu.Lock()
		if *budget <= 0 {
			mu.Unlock()
			return out, true
		}
		*budget--
		mu.Unlock()

		q.Set(name, strconv.Itoa(cur+i))
		u.RawQuery = q.Encode()
		target := u.String()
		if !cfg.InScope(target) {
			continue
		}
		resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
		if err != nil || resp == nil || resp.Blocked {
			continue
		}
		// 内容必须真的变了: 骨架不同才算新页面。
		sk := skeleton(resp.Text())
		if sk == baseSkeleton {
			// 和第一页一模一样 —— 到最后一页了, 后面的也不用试。
			break
		}
		if absInt(len(resp.Body)-baseLen) < baseLen/10 && len(resp.Body) < 4096 {
			break
		}
		baseSkeleton = sk
		baseLen = len(resp.Body)
		out = append(out, target)
	}
	return out, true
}

// pagedMarks 是"这个页面有分页"的痕迹。
//
// 认的是控件的名字和结构, 不认具体取值 —— 中文站与英文站各有各的说法,
// 而真正要判断的是"页面上存在一个通往其它页的入口"。
var pagedMarks = []string{
	"下一页", "下一頁", "下页", "next page", "nextpage", ">next<", "«next",
	"pagination", "pager", "page-link", "page-item", "pagination-item",
	"上一页", "上一頁", "prev page", "previous page", ">prev<",
	"共 ", "共%d", "total pages", "totalpage", "page=2", "page%3D2",
	"&page=", "?page=", "pageNo=", "pageNum=", "pageIndex=",
	"load more", "加载更多", "查看更多", "el-pagination", "ant-pagination",
	"layui-laypage", "data-page=", "rel=\"next\"", "rel='next'",
}

// looksPaged 判断一个页面看起来有没有分页控件。
//
// 这一道闸是"要不要自己拼 ?page=2"的前提。不做的话, 对每个页面都多花
// 三个请求去试一个大概率不存在的参数 —— 三百个页面就是九百个请求,
// 而收益只是"确认了它们不分页"。
func looksPaged(body string) bool {
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	low := strings.ToLower(body)
	for _, m := range pagedMarks {
		if strings.Contains(low, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// skeleton 是页面结构的摘要, 用来判断"两次响应是不是同一个页面"。
//
// 做法: 去掉全部空白与数字, 再取前 4KB。数字去掉是关键 ——
// 列表页翻页时变化的正是条目里的数字, 保留它会让每一页的骨架都不同,
// 而我们要判断的是"模板结构变没变"。
var skeletonDigits = regexp.MustCompile(`[0-9]+`)

func skeleton(s string) string {
	if len(s) > 8192 {
		s = s[:8192]
	}
	s = skeletonDigits.ReplaceAllString(s, "#")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	if len(out) > 4096 {
		out = out[:4096]
	}
	return out
}

// ---- 小工具 ----

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// DecodeJSON 尽力把一段正文解析成 JSON, 失败返回 nil。
// 供调用方复用同一份正文做二次解析, 避免重复发请求。
func DecodeJSON(body string) any {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return nil
	}
	return v
}

// Describe 给报告用的一句话描述。
func (s Stats) Describe() string {
	return fmt.Sprintf("取回 %d 页, 新地址 %d 个 (翻页 %d / 路由 %d / 接口 %d)",
		s.Fetched, s.Found+s.Pages, s.Pages, s.Hash, s.API)
}
