// Package dirbrute 做主动端点发现: 用词表把目标上"没有任何链接指向"的
// 路径、目录、接口和备份文件找出来。
//
// 为什么需要它: rscan 的入口全部来自"别人提到过的地址" —— 页面上写着的链接、
// sitemap 里声明的路径、归档里存过的 URL、脚本里拼出来的接口。
// 这套路子覆盖面其实不小, 但它有一个结构性上限: **没有任何人提到过的地方,
// 它永远看不见**。而后台入口、内部接口、测试页面、备份文件恰恰全是这一类 ——
// 开发者自己知道地址, 不会把它写进导航, 更不会让它进 sitemap。
//
// 这个包补的就是这一块, 做法是主动去猜。猜的代价是请求量, 所以三道闸门缺一不可:
//
//  1. **软 404 标定。** 先用几个必然不存在的路径问一遍, 把"什么响应代表
//     '这里没东西'"记下来。不标定就会把每个 catch-all 页面都当成命中 ——
//     大量 SPA 和网关对任意路径都返回 200 加同一个壳, 不标定的话
//     一份六百个词的词表能报出六百个"发现"。
//
//  2. **请求预算。** 爆破是唯一一种请求量由词表大小决定、而不是由目标内容决定的
//     阶段, 不单独记账的话它能把整轮扫描的预算一次吃光。
//
//  3. **逐主机轮转。** 通配符扫描下几十个主机共用一份预算, 按主机顺序跑完
//     第一个主机的做法会让后面的主机一个词都轮不到。这里按轮次发牌。
package dirbrute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan/wordlists"
)

// Options 控制一次端点发现的行为。
type Options struct {
	// Seeds 是要爆破的起始地址 (通常是每个主机的根地址)。
	Seeds []string
	// Words 是目录与页面路径词表。为空时用内嵌词表。
	Words []string
	// Budget 是本次最多发出多少个请求。<=0 表示不额外限制 (仍受全局预算约束)。
	Budget int
	// Concurrency 是并发协程数。
	Concurrency int
	// Depth 是递归层数: 1 表示只在起始目录下试一轮。
	Depth int
	// Exts 非空时对"已确认存在的目录"补测文件扩展名。
	Exts []string
	// TechPaths 是按识别到的技术栈补充的路径, 键是主机名。
	// 认出了 Spring Boot 就该先去试 actuator —— 那比按字母序试六百个通用词有价值。
	TechPaths map[string][]string
	// KeepBody 为真时把命中响应的正文留在 Hit 里。默认关, 大批命中时正文很占内存。
	KeepBody bool
	// OnProbe 每完成一个路径的探测回调一次 (含被软 404 滤掉的)。
	// 图形界面靠它把进度条推动起来; 命令行不设置它, 行为不变。
	OnProbe func(done int)
}

// Hit 是一次成功的端点发现。
type Hit struct {
	URL    string
	Status int
	// FinalURL 是跟完重定向之后停在的地址, 与 URL 不同才有值。
	FinalURL string
	// Kind 是这条命中的性质: directory/page/json/script/text/gated/error/redirect/blocked。
	Kind string
	// Title 是 HTML 页面的标题, 让人一眼认出这是什么系统。
	Title string
	// Size 是响应体字节数。
	Size int
	// Depth 是它在第几层被发现 (起始目录为 0)。
	Depth int
	// From 是发现它的父地址。
	From string
	// Note 是补充说明, 例如重定向目标或被拦下的原因。
	Note string
	// Body 仅在 Options.KeepBody 为真时有值。
	Body []byte
}

// Result 是一次端点发现的产出。
type Result struct {
	// Hits 是保留下来的发现, 已按信息量排序。
	Hits []Hit
	// Outlinks 是从响应体里挖出的同源地址, 交给抓取器继续展开。
	Outlinks []string
	// Params 是从响应体里挖出的参数名候选。
	Params []string
	// Probed 是被试过的路径数 (等于发出的请求数)。
	Probed int64
	// Soft404 是被软 404 判定丢掉的响应数。
	Soft404 int64
	// Blocked 是被防护设备拦下的响应数。
	Blocked int64
	// BudgetHit 为真表示预算用尽而提前结束。
	BudgetHit bool
	// Calibrated 是标定成功的起始目录数。为 0 时说明标定全部失败,
	// 这一轮的命中会有较多水分, 报告里要说明。
	Calibrated int
}

// URLs 返回命中里的页面地址, 供抓取与注入点登记使用。
func (r *Result) URLs() []string {
	out := make([]string, 0, len(r.Hits))
	for _, h := range r.Hits {
		switch h.Kind {
		case "blocked":
			continue
		}
		out = append(out, h.URL)
	}
	return out
}

// calibrateNames 是软 404 标定用的路径。刻意选"像人随手敲的、但一定不存在"的串。
var calibrateNames = []string{"r1scan-not-here-8f31c", "r1scan-not-here-2b7ea", "zzq1x9k7v3m5/"}

// maxRecursionDirs 是每层递归最多展开几个目录。
//
// 递归是端点发现里唯一会指数增长的一步: 一个目录下命中十个目录, 每个再试六百个词,
// 两层就是六十万请求。所以对递归的目录数单独封顶, 而不是只靠总量预算 ——
// 总量预算只能保证"不超", 保证不了"钱花在有产出的方向上"。
const maxRecursionDirs = 40

// maxRecursionPathDepth 是允许递归到的最深路径层数 (相对主机根算)。
const maxRecursionPathDepth = 2

// minBodyBytes 是"这个响应里有实质内容"的最小字节数。
//
// 取 120: 网关的软 404 壳、空 JSON、标准错误页都在这个数以下,
// 而真实的登录页、接口响应、目录列表都在它以上。
const minBodyBytes = 120

// maxMineBytes 是挖链接时最多看多少字节。目录爆破的命中里可能有几 MB 的
// 打包产物, 全文跑正则不值当。
const maxMineBytes = 512 << 10

// Run 执行一次主动端点发现。
func Run(ctx context.Context, cfg *config.Config, cli *httpx.Client, opt Options, logf func(string, ...any)) *Result {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	res := &Result{}
	if len(opt.Seeds) == 0 {
		return res
	}
	words := opt.Words
	if len(words) == 0 {
		words = wordlists.DirPaths()
	}
	if opt.Concurrency < 1 {
		opt.Concurrency = 8
	}
	if opt.Depth < 1 {
		opt.Depth = 1
	}
	if opt.Budget <= 0 {
		opt.Budget = 1 << 30
	}

	// ---- 1. 软 404 标定 ----
	soft := newSoft404()
	var bases []string
	for _, s := range opt.Seeds {
		if b, ok := normalizeBase(s); ok {
			bases = append(bases, b)
		}
	}
	if len(bases) == 0 {
		return res
	}
	for _, b := range bases {
		if ctx.Err() != nil {
			break
		}
		if soft.calibrate(ctx, cli, b) {
			res.Calibrated++
		}
	}
	// 标定花的请求从本次预算里扣掉: 不扣的话最后一轮会超发几个请求。
	budget := opt.Budget - 3*res.Calibrated
	if budget < len(words)/8 {
		logf("端点发现: 标定后剩余预算 %d, 不足词表的八分之一, 跳过本轮", budget)
		return res
	}

	// ---- 2. 逐层发牌 ----
	// 每一层都按"主机轮转 x 词表顺序"发牌, 这样预算不够时是
	// "每个主机都浅扫了一遍", 而不是"第一个主机深扫、其余一个词都没轮到"。
	frontier := bases
	for depth := 1; depth <= opt.Depth && ctx.Err() == nil; depth++ {
		targets := planTargets(frontier, words, opt, depth)
		if len(targets) == 0 {
			break
		}
		if len(targets) > budget {
			res.BudgetHit = true
			targets = targets[:budget]
			logf("端点发现: 第 %d 层只剩 %d 个请求预算, 只试前 %d 个路径",
				depth, budget, len(targets))
		}
		logf("端点发现: 第 %d 层, %d 个目录 x 词表, 本层试 %d 个路径",
			depth, len(frontier), len(targets))
		probed := runLevel(ctx, cfg, cli, targets, depth, soft, opt, res, logf)
		res.Probed += probed
		budget -= int(probed)
		if res.BudgetHit || budget <= 0 {
			break
		}
		frontier = pickRecursionDirs(res, depth)
		if len(frontier) == 0 {
			break
		}
	}

	res.Soft404 = soft.dropped.Load()
	sortHits(res.Hits)
	res.Params = dedupeStrings(res.Params)
	res.Outlinks = dedupeStrings(res.Outlinks)
	return res
}

// planTargets 把"目录 x 词表"展开成待试地址, 并做逐主机轮转。
//
// 轮转的具体做法: 外层是词, 内层是目录。也就是"每个目录各试第一个词、
// 再各试第二个词", 而不是"把第一个目录的整份词表试完再换下一个"。
func planTargets(dirs, words []string, opt Options, depth int) []string {
	out := make([]string, 0, len(dirs)*len(words))
	for i, w := range words {
		// 技术栈专属路径只在该主机的第一层试一次, 不随深度重复。
		for _, d := range dirs {
			out = append(out, joinPath(d, w))
			// 文件扩展名补测: 只对带点的词做, 只在第一层做。
			// 更深的目录下再铺扩展名, 请求量翻十倍, 而备份文件几乎全在根和一级目录。
			if depth == 1 && len(opt.Exts) > 0 && strings.Contains(w, ".") {
				for _, e := range opt.Exts {
					out = append(out, joinPath(d, w+e))
				}
			}
		}
		// 每个词发完一轮就检查一次预算是否已经明显不够, 及早停手。
		if i > 0 && i%64 == 0 && len(out) > 200000 {
			break
		}
	}
	return out
}

// runLevel 并发跑完一层, 返回实际发出的请求数。
func runLevel(ctx context.Context, cfg *config.Config, cli *httpx.Client, targets []string, depth int, soft *soft404, opt Options, res *Result, logf func(string, ...any)) int64 {
	var (
		mu     sync.Mutex
		probed int64
		wg     sync.WaitGroup
	)
	// 每个 URL 只试一次: 递归展开之后不同父目录会拼出同一个地址。
	seen := map[string]bool{}
	queue := make([]string, 0, len(targets))
	for _, t := range targets {
		if seen[t] {
			continue
		}
		// 作用域闸门在发牌阶段再过一次。客户端自己也会拦, 但在进 goroutine
		// 之前拦能省下一次失败记账和一轮调度。
		if !cfg.InScope(t) {
			continue
		}
		seen[t] = true
		queue = append(queue, t)
	}

	work := make(chan string, opt.Concurrency*4)
	for i := 0; i < opt.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range work {
				if ctx.Err() != nil {
					continue
				}
				h, links, params := probeOne(ctx, cli, target, depth, soft, opt)
				mu.Lock()
				probed++
				done := probed
				if h != nil {
					res.Hits = append(res.Hits, *h)
					if h.Note == "blocked" {
						res.Blocked++
					}
				}
				if len(links) > 0 {
					res.Outlinks = append(res.Outlinks, links...)
				}
				if len(params) > 0 {
					res.Params = append(res.Params, params...)
				}
				mu.Unlock()
				if opt.OnProbe != nil {
					opt.OnProbe(int(done))
				}
			}
		}()
	}
	for _, t := range queue {
		if ctx.Err() != nil {
			break
		}
		work <- t
	}
	close(work)
	wg.Wait()
	return probed
}

// pickRecursionDirs 从本层命中里挑出下一层要展开的目录。
//
// 挑法: 只看 2xx 的 HTML 页面, 地址以斜杠结尾, 或者响应里确实有指向
// 同目录下其它路径的链接。只按状态码挑会把一堆模板页当成目录递归下去,
// 而每递归一层都要花掉整份词表的请求。
func pickRecursionDirs(res *Result, doneDepth int) []string {
	if len(res.Hits) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range res.Hits {
		if len(out) >= maxRecursionDirs {
			break
		}
		if h.Depth != doneDepth {
			continue
		}
		if h.Kind != "directory" && h.Kind != "page" && h.Kind != "json" {
			continue
		}
		if h.Status < 200 || h.Status >= 300 {
			continue
		}
		base := ensureSlash(h.URL)
		if seen[base] {
			continue
		}
		if pathDepth(base) > maxRecursionPathDepth {
			continue
		}
		seen[base] = true
		out = append(out, base)
	}
	return out
}

// probeOne 请求一个地址, 判断它是不是一个真实存在的端点。
// 返回命中的描述、从正文里挖出的同源链接、以及参数名候选。
func probeOne(ctx context.Context, cli *httpx.Client, target string, depth int, soft *soft404, opt Options) (*Hit, []string, []string) {
	resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
	if err != nil || resp == nil {
		return nil, nil, nil
	}
	soft.noteProbe()
	// ---- 判断顺序很要紧 ----
	//
	// 一定是"先软 404 标定, 再判拦截", 不能反过来。
	// 原因: 目标应用自己的 401/403 会被 httpx 标记成 Blocked (那个判定只看
	// "状态码是 403 且页面没有标题"), 而被拒绝的路径恰恰是最有价值的入口线索 ——
	// 它说明"这里有东西"。先标定的话, 一个对所有路径都返回 403 的站点
	// 会在这一步被整片滤掉, 不会污染后面的结果。
	if soft.match(resp) {
		soft.dropped.Add(1)
		return nil, nil, nil
	}
	if isGateStatus(resp.Status) {
		if soft.gateTooCommon() {
			// 试过的路径里绝大多数都是 401/403: 那是站点级的策略,
			// 不是"某个路径存在"。继续报到结果里就是噪声 ——
			// 六百个词会产出六百条一模一样的"发现"。
			soft.dropped.Add(1)
			return &Hit{URL: target, Status: resp.Status, Kind: "blocked",
				Note: "blocked", Depth: depth}, nil, nil
		}
		soft.noteGate()
		h := &Hit{URL: target, Status: resp.Status, Kind: "gated", Depth: depth,
			Note: fmt.Sprintf("HTTP %d (地址存在, 但被拒绝)", resp.Status)}
		if resp.URL != target {
			h.FinalURL = resp.URL
		}
		links, params := mine(resp, target)
		return h, links, params
	}
	if resp.Blocked {
		soft.noteBlocked()
		return &Hit{URL: target, Status: resp.Status, Kind: "blocked", Note: "blocked", Depth: depth}, nil, nil
	}
	h := classify(target, depth, resp)
	links, params := mine(resp, target)
	if h == nil {
		// 不算命中, 但正文里挖出来的地址照样有价値: 一个不存在的路径
		// 也可能返回一段带着真实接口地址的错误页。
		return nil, links, params
	}
	if opt.KeepBody {
		h.Body = resp.Body
	}
	return h, links, params
}

// isGateStatus 判断状态码是不是"被拒绝"。
func isGateStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired,
		http.StatusProxyAuthRequired, http.StatusTooManyRequests:
		return true
	}
	return false
}

// classify 判定一个响应是否构成"端点存在"。
func classify(target string, depth int, resp *httpx.Response) *Hit {
	ct := strings.ToLower(resp.ContentType)
	h := &Hit{URL: target, Status: resp.Status, Size: len(resp.Body), Depth: depth}
	if resp.URL != target {
		h.FinalURL = resp.URL
	}
	htmlLike := strings.Contains(ct, "html") || strings.Contains(ct, "xml") || ct == ""
	jsonLike := strings.Contains(ct, "json")
	textLike := strings.Contains(ct, "text/plain") || strings.Contains(ct, "text/csv")
	jsLike := strings.Contains(ct, "javascript")

	switch {
	case resp.Status >= 500:
		// 500 只在软 404 已经滤掉"对任意路径返回 500"的站点之后才算线索:
		// 到这里还能剩的, 大多是真实处理器在报错。
		h.Kind = "error"
		h.Note = fmt.Sprintf("HTTP %d", resp.Status)
		return h
	case resp.Status == 401 || resp.Status == 403:
		// 被拒绝本身就说明"这里有东西"。这不是漏洞, 是给人接着测的入口线索。
		h.Kind = "gated"
		h.Note = fmt.Sprintf("HTTP %d", resp.Status)
		return h
	case resp.Status >= 300 && resp.Status < 400:
		loc := resp.Header.Get("Location")
		h.Kind = "redirect"
		h.Note = "跳转到 " + loc
		if loc == "" || !sameSite(target, loc) || isHomeLike(loc) {
			// 跳到站外或者是回首页的 catch-all 规则, 不算发现。
			return nil
		}
		return h
	case resp.Status >= 200 && resp.Status < 300:
		switch {
		case jsonLike:
			if len(resp.Body) < minBodyBytes {
				return nil
			}
			h.Kind = "json"
			h.Note = "JSON 响应"
			return h
		case htmlLike:
			if len(resp.Body) < minBodyBytes {
				return nil
			}
			h.Title = titleOf(resp.Body)
			if looksLikeGeneric404(resp.Text()) {
				return nil
			}
			if h.Title == "" && len(resp.Body) < 400 {
				return nil
			}
			if strings.HasSuffix(target, "/") {
				h.Kind = "directory"
				h.Note = "目录"
			} else {
				h.Kind = "page"
			}
			return h
		case jsLike:
			// 能直接访问的 .js 往往就是打包入口, 里面是整片路由表和接口。
			if len(resp.Body) < 512 {
				return nil
			}
			h.Kind = "script"
			h.Note = "JavaScript 文件"
			return h
		case textLike:
			if len(resp.Body) < minBodyBytes {
				return nil
			}
			h.Kind = "text"
			h.Note = "文本响应"
			return h
		default:
			return nil
		}
	}
	return nil
}

// titleOf 取 HTML 的 title。
func titleOf(body []byte) string {
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return ""
	}
	var out string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if out != "" {
			return
		}
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "title") {
			var b strings.Builder
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				if c.Type == html.TextNode {
					b.WriteString(c.Data)
				}
			}
			out = strings.TrimSpace(b.String())
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// ---- 软 404 ----

// soft404 记录"这个站点上不存在的东西长什么样"。
//
// 标定是这一步能做对的前提。实测过的几种形态:
//
//	SPA 前端:  任意路径返回 200 + 同一个应用外壳
//	网关:      任意路径返回 200 + 一个固定的 JSON 错误体
//	反向代理:  任意路径 302 到登录页
//	部分站点:  任意路径返回 403 + 统一拦截页
//
// 这四种里, 只有标定能区分"这个路径真的存在"和"这个站点对什么都这么说"。
type soft404 struct {
	mu     sync.Mutex
	probes []fingerprint
	// dropped 是被判定为软 404 而丢掉的响应数。
	dropped atomic.Int64
	// blockedStreak 是连续被拦次数。站点一开始就拦我们的话,
	// 后面所有命中的可信度都要打折扣 —— 这里只记数, 不下结论。
	blockedStreak int
	// gateSeen / gateTotal 用于判断"被拒绝"到底是某个路径的属性,
	// 还是整个站点的策略。见 gateTooCommon。
	gateSeen  int
	gateTotal int
}

// gateTooCommon 判断"被拒绝"的响应是不是已经多到不像单条线索。
//
// 判据: 试过至少 20 次, 且其中 6 成以上都是 401/403/429。
// 一个真实存在的后台被拒绝是常态, 但如果六百个词里有四百个都被拒绝,
// 那说明这是网关策略 —— 把它们全报出来只会把真正的线索埋掉。
func (s *soft404) gateTooCommon() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gateTotal < 20 {
		return false
	}
	return s.gateSeen*10 >= s.gateTotal*6
}

// noteGate 记一次"路径存在但被拒绝"。
func (s *soft404) noteGate() {
	s.mu.Lock()
	s.gateSeen++
	s.gateTotal++
	s.mu.Unlock()
}

// noteProbe 记一次普通探测 (用于给 gateTooCommon 算分母)。
func (s *soft404) noteProbe() {
	s.mu.Lock()
	s.gateTotal++
	s.mu.Unlock()
}

// fingerprint 是一个响应的可比较摘要。
type fingerprint struct {
	status  int
	bodyLen int // 归一化之后的长度桶 (64 字节一桶)
	sum     string
	ct      string
}

func newSoft404() *soft404 { return &soft404{} }

// 下面这几条正则去掉"每次响应都会变"的东西: 时间戳、十六进制 ID、
// 长数字串、CSRF 令牌。不去掉的话, 同一个软 404 页面的两次响应哈希永远不同,
// 标定就失效了。
var (
	isoTimeRe  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?`)
	tokenAttr  = regexp.MustCompile(`(?i)(csrf[-_]?token|nonce|_token)["']?\s*[:=]\s*["']?[^"'\s&<>]{6,}`)
	hexTokenRe = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
	numTokenRe = regexp.MustCompile(`\b\d{4,}\b`)
)

func normalizeBody(s string) string {
	if len(s) > 64<<10 {
		s = s[:64<<10]
	}
	s = isoTimeRe.ReplaceAllString(s, "T")
	s = tokenAttr.ReplaceAllString(s, "TK")
	s = hexTokenRe.ReplaceAllString(s, "H")
	s = numTokenRe.ReplaceAllString(s, "N")
	return s
}

func fingerprintOf(resp *httpx.Response) fingerprint {
	norm := normalizeBody(resp.Text())
	sum := sha256.Sum256([]byte(norm))
	ct := strings.ToLower(resp.ContentType)
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return fingerprint{
		status:  resp.Status,
		bodyLen: len(norm) / 64,
		sum:     hex.EncodeToString(sum[:8]),
		ct:      strings.TrimSpace(ct),
	}
}

// calibrate 对一个起始目录试探几个必然不存在的路径, 返回是否标定成功。
func (s *soft404) calibrate(ctx context.Context, cli *httpx.Client, base string) bool {
	got := false
	for _, name := range calibrateNames {
		if ctx.Err() != nil {
			return got
		}
		resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: joinPath(base, name)})
		if err != nil || resp == nil || resp.Blocked {
			continue
		}
		s.mu.Lock()
		s.probes = append(s.probes, fingerprintOf(resp))
		s.mu.Unlock()
		got = true
	}
	return got
}

// match 判断这个响应是不是"不存在"的样子。
func (s *soft404) match(resp *httpx.Response) bool {
	s.mu.Lock()
	probes := s.probes
	s.mu.Unlock()
	if len(probes) == 0 {
		return false
	}
	fp := fingerprintOf(resp)
	for _, p := range probes {
		// 状态码、内容类型、长度桶三者一致, 且正文归一化之后完全一样,
		// 才算同一个软 404。只比状态码会把真实页面整片误杀。
		if p.status == fp.status && p.ct == fp.ct && p.bodyLen == fp.bodyLen && p.sum == fp.sum {
			return true
		}
	}
	return false
}

func (s *soft404) noteBlocked() {
	s.mu.Lock()
	s.blockedStreak++
	s.mu.Unlock()
}

// ---- 正文挖掘 ----

var (
	attrURLRe    = regexp.MustCompile(`(?i)\b(?:href|src|action)\s*=\s*["']([^"'\s>]{2,300})["']`)
	quotedPathRe = regexp.MustCompile(`["'](/(?:[A-Za-z0-9_\-.]+/){0,6}[A-Za-z0-9_\-.]+(?:\?[A-Za-z0-9_\-=&%.]{0,120})?)["']`)
	queryParamRe = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)
	jsonKeyRe    = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_]{2,40})"\s*:`)
)

// mine 从一个响应里挖出同源地址和参数名。零额外请求。
func mine(resp *httpx.Response, target string) (links, params []string) {
	body := resp.Body
	if len(body) > maxMineBytes {
		body = body[:maxMineBytes]
	}
	text := string(body)
	base, err := url.Parse(resp.URL)
	if err != nil {
		base, err = url.Parse(target)
		if err != nil {
			return nil, nil
		}
	}
	for _, m := range attrURLRe.FindAllStringSubmatch(text, 300) {
		if u := sameSiteURL(base, m[1]); u != "" {
			links = append(links, u)
		}
	}
	for _, m := range quotedPathRe.FindAllStringSubmatch(text, 300) {
		if u := sameSiteURL(base, m[1]); u != "" {
			links = append(links, u)
		}
	}
	for _, m := range queryParamRe.FindAllStringSubmatch(text, 400) {
		params = append(params, m[1])
	}
	for _, m := range jsonKeyRe.FindAllStringSubmatch(text, 200) {
		params = append(params, m[1])
	}
	return links, params
}

// sameSiteURL 把相对/绝对地址解析到同源, 跨源的丢掉。
//
// 爆破拿回来的正文里混着大量外部资源地址 (CDN、统计脚本、广告)。
// 放进抓取队列不但是浪费, 还会把作用域闸门顶出授权范围。
func sameSiteURL(base *url.URL, raw string) string {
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
	return abs.String()
}

// ---- 小工具 ----

// normalizeBase 把一个种子地址归一化成"以 / 结尾的目录地址"。
//
// 起始目标可能带着路径 (/app/index.html), 这时该爆破的是它所在的目录,
// 而不是把词拼在文件名后面。
func normalizeBase(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	if !strings.HasSuffix(p, "/") {
		if i := strings.LastIndexByte(p, '/'); i >= 0 {
			last := p[i+1:]
			if strings.Contains(last, ".") {
				p = p[:i+1] // 末段像文件, 退到它所在的目录
			} else {
				p += "/" // 末段不像文件, 它自己就是目录
			}
		} else {
			p = "/"
		}
	}
	return u.Scheme + "://" + u.Host + p, true
}

func joinPath(base, word string) string {
	word = strings.TrimPrefix(word, "/")
	if word == "" {
		return base
	}
	return base + word
}

func ensureSlash(raw string) string {
	if strings.HasSuffix(raw, "/") {
		return raw
	}
	return raw + "/"
}

// pathDepth 数一个地址在主机根之下有几层。
func pathDepth(raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		return 99
	}
	return strings.Count(strings.Trim(u.Path, "/"), "/")
}

// sameSite 判断 Location 是不是站内地址。
func sameSite(baseURL, loc string) bool {
	b, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	l, err := url.Parse(loc)
	if err != nil {
		return false
	}
	if l.IsAbs() {
		return strings.EqualFold(l.Host, b.Host)
	}
	// 相对地址里除了协议相对写法 ("//host/path"), 其余都算站内。
	return !strings.HasPrefix(loc, "//")
}

// isHomeLike 判断一个地址是不是"回首页"。
// 这类跳转是 catch-all 规则的典型表现, 不代表那个路径真的存在。
func isHomeLike(loc string) bool {
	l, err := url.Parse(loc)
	if err != nil {
		return false
	}
	p := strings.Trim(l.Path, "/")
	return p == "" || p == "index.html" || p == "index.php" || p == "home"
}

// generic404Re 匹配"标准 404 页面"的典型措辞。
//
// 有些站点对不存在的路径返回 200 + 一段解释文字, 而标定用的随机路径
// 恰好被 WAF 或缓存特殊处理了, 标定就没命中。这里按内容再兜一层。
var generic404Re = regexp.MustCompile(`(?i)(page not found|404 not found|does not exist|无此页面|页面不存在|找不到页面|资源不存在|请求的页面不存在)`)

func looksLikeGeneric404(body string) bool {
	if len(body) > 4096 {
		return false
	}
	return generic404Re.MatchString(body)
}

// sortHits 把发现按信息量排序。
//
// 口径: 能直接进去的页面 > 需要凭据的入口 > 报错的地址 > 跳转。
// 同一档里短的路径排前面 —— 短路径更可能是应用主干, 长路径更可能是细节页。
func sortHits(hits []Hit) {
	rank := map[string]int{
		"directory": 0, "page": 1, "json": 2, "script": 3,
		"gated": 4, "error": 5, "text": 6, "redirect": 7, "blocked": 8,
	}
	sort.SliceStable(hits, func(i, j int) bool {
		a, b := hits[i], hits[j]
		if ra, rb := rank[a.Kind], rank[b.Kind]; ra != rb {
			return ra < rb
		}
		if la, lb := len(a.URL), len(b.URL); la != lb {
			return la < lb
		}
		return a.URL < b.URL
	})
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
