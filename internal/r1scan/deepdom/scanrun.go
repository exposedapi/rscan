package deepdom

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// ScanOptions 是这一层检测的开关。
type ScanOptions struct {
	// Pages 是要检测的页面。
	Pages []string
	// MaxPages 是最多检测几个页面。
	MaxPages int
	// MaxScriptsPerPage 是每个页面最多读几个脚本。
	MaxScriptsPerPage int
	// Verify 为真时打开浏览器做污点验证。
	Verify bool
	// Visits 是浏览器访问次数上限。每次访问都是一次真实的页面加载,
	// 这是这一层最贵的一步, 必须单独封顶。
	Visits int
	// Concurrency 是并发数。
	Concurrency int
	// Static 为真时做静态数据流分析。关掉它只做运行时验证。
	Static bool
	// MaxFindings 是这一层最多产出多少条结论。
	MaxFindings int
	// OnVisit 每完成一次浏览器访问回调一次。图形界面靠它推动进度;
	// 命令行不设置它, 行为不变。
	OnVisit func(done int)
	// OnPhase 报告这一层内部换到了哪一步 (取页面脚本 / 静态分析 / 浏览器验证)。
	OnPhase func(text, note string)
}

// ScanResult 是一次 DOM 层检测的产出。
type ScanResult struct {
	// Findings 是可以直接并进主报告的发现。
	Findings []*model.Finding
	// Leads 是静态分析出来的线索 (没有浏览器验证时只有它)。
	Leads []Finding
	// PagesScanned 是被检测的页面数。
	PagesScanned int
	// ScriptsScanned 是被读过的脚本数。
	ScriptsScanned int
	// Visits 是实际发生的浏览器访问次数。
	Visits int
	// Verified 是经浏览器确认到达 sink 的数据流数。
	Verified int
	// Executed 是经浏览器确认真的执行了的数量。
	Executed int
	// Blocked 是被拦下的页面数。
	Blocked int
	// Failed 是浏览器访问失败的次数。
	Failed int
	// BudgetHit 为真表示访问次数用完而提前结束。
	BudgetHit bool
	// Folded 是被折叠掉的重复实例数。
	//
	// 同一种数据流会在几十个由同一套模板生成的页面上重复出现。
	// 折叠掉的条数必须如实报出来: 不说的话, 使用者看到"4 条"会以为
	// 只有四处, 而实际是六十处 —— 那会直接影响修复的优先级判断
	// (改一个共用模板 vs 改六十个地方)。
	Folded int
}

// verified 是一条经浏览器确认过的数据流。
type verified struct {
	page     string
	source   string
	sink     string
	poc      string
	evidence string
	exec     bool
}

// phase 报告一次内部步骤切换。
func (o ScanOptions) phase(text, note string) {
	if o.OnPhase != nil {
		o.OnPhase(text, note)
	}
}

// Run 执行一次 DOM 型 XSS 专项检测。
func Run(ctx context.Context, cfg *config.Config, cli *httpx.Client, br *Browser, opt ScanOptions, logf func(string, ...any)) *ScanResult {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	res := &ScanResult{}
	pages := dedupeStrings(opt.Pages)
	if len(pages) == 0 {
		return res
	}
	if opt.MaxPages <= 0 {
		opt.MaxPages = 200
	}
	if len(pages) > opt.MaxPages {
		pages = pages[:opt.MaxPages]
	}
	if opt.MaxScriptsPerPage <= 0 {
		opt.MaxScriptsPerPage = 6
	}
	if opt.Concurrency < 1 {
		opt.Concurrency = 4
	}
	if opt.MaxFindings <= 0 {
		opt.MaxFindings = 60
	}

	// ---- 1. 取页面与脚本, 做静态分析 ----
	opt.phase("取回页面与脚本", "最多 "+strconv.Itoa(len(pages))+" 个页面, 每页再取几个脚本")
	var data []pdata
	var mu sync.Mutex
	work := make(chan string, opt.Concurrency*2)
	var wg sync.WaitGroup
	for i := 0; i < opt.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if ctx.Err() != nil {
					continue
				}
				pd, ok := fetchPageScripts(ctx, cfg, cli, p, opt.MaxScriptsPerPage)
				if !ok {
					continue
				}
				mu.Lock()
				data = append(data, pd)
				done := len(data)
				mu.Unlock()
				opt.OnPhase("取回页面与脚本", "已取 "+strconv.Itoa(done)+" / "+strconv.Itoa(len(pages)))
			}
		}()
	}
	for _, p := range pages {
		work <- p
	}
	close(work)
	wg.Wait()
	res.PagesScanned = len(data)

	if opt.Static {
		opt.phase("静态数据流分析", "把脚本本身读一遍, 找运行时没走到的那些分支")
		var leads []Finding
		seen := map[string]bool{}
		addLead := func(f Finding) {
			if k := f.Key(); !seen[k] {
				seen[k] = true
				leads = append(leads, f)
			}
		}
		for _, pd := range data {
			// 页面自己的 HTML 也算脚本的一部分: 内联 script 里的数据流
			// 同样会在浏览器里执行。
			for _, f := range Analyze(pd.url, "", pd.html) {
				addLead(f)
			}
			res.ScriptsScanned += len(pd.scripts)
			for _, js := range pd.scripts {
				for _, f := range Analyze(pd.url, "", js) {
					addLead(f)
				}
			}
		}
		sort.SliceStable(leads, func(i, j int) bool {
			if leads[i].Page != leads[j].Page {
				return leads[i].Page < leads[j].Page
			}
			return leads[i].Sink < leads[j].Sink
		})
		res.Leads = leads
		if len(leads) > 0 {
			logf("DOM 静态分析: %d 个页面 %d 个脚本里找到 %d 条可疑数据流",
				res.PagesScanned, res.ScriptsScanned, len(leads))
		}
	}

	// ---- 2. 浏览器验证 ----
	//
	// 没有浏览器时这一步整个跳过, 静态线索照样交出去 —— 它们标着
	// "未验证", 是给人接着看的线索, 不会被当成漏洞。
	if !opt.Verify || br == nil || ctx.Err() != nil {
		res.Findings = leadsToFindings(res.Leads, opt.MaxFindings)
		return res
	}
	if opt.Visits <= 0 {
		opt.Visits = 300
	}
	opt.phase("浏览器验证",
		"最多 "+strconv.Itoa(opt.Visits)+" 次页面加载, 每个页面要把污点投进各个输入源再打开")

	// 候选按"最可能出货"排序: 静态分析已经指出源和 sink 的页面排前面。
	byPage := map[string][]Finding{}
	for _, l := range res.Leads {
		byPage[l.Page] = append(byPage[l.Page], l)
	}
	ordered := make([]string, 0, len(data))
	for _, pd := range data {
		ordered = append(ordered, pd.url)
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		return len(byPage[ordered[i]]) > len(byPage[ordered[j]])
	})

	var (
		visits   atomic.Int64
		budgetHi atomic.Bool
	)
	var results []verified
	var rmu sync.Mutex

	vwork := make(chan string, opt.Concurrency*2)
	var vwg sync.WaitGroup
	for i := 0; i < opt.Concurrency; i++ {
		vwg.Add(1)
		go func() {
			defer vwg.Done()
			for p := range vwork {
				if ctx.Err() != nil {
					continue
				}
				for _, cand := range candidatesFor(p, byPage[p]) {
					if ctx.Err() != nil {
						break
					}
					if visits.Load() >= int64(opt.Visits) {
						budgetHi.Store(true)
						break
					}
					visits.Add(1)
					v, err := br.Visit(ctx, cand.url, VisitOptions{
						Taint:     cand.taint,
						Sources:   cand.sources,
						Interact:  true,
						PushRoute: cand.route,
					})
					if opt.OnVisit != nil {
						opt.OnVisit(int(visits.Load()))
					}
					if err != nil {
						rmu.Lock()
						res.Failed++
						rmu.Unlock()
						continue
					}
					if v.Blocked {
						rmu.Lock()
						res.Blocked++
						rmu.Unlock()
						continue
					}
					rmu.Lock()
					res.Visits++
					sinkHits := v.SinkHits(cand.taint)
					execs := v.ExecHits()
					for _, h := range sinkHits {
						results = append(results, verified{
							page: p, source: cand.source, sink: h.Sink,
							poc: cand.url, evidence: trimEv(h.Value), exec: false,
						})
					}
					for _, h := range execs {
						// 只有带着本次污点的执行才算数: 页面自己弹的对话框不是漏洞。
						if cand.taint != "" && !strings.Contains(h.Value, cand.taint) {
							continue
						}
						results = append(results, verified{
							page: p, source: cand.source, sink: "exec:" + h.Sink,
							poc: cand.url, evidence: trimEv(h.Value), exec: true,
						})
					}
					rmu.Unlock()
					// 已经确认执行了就没必要再试这个页面上的别的候选。
					if len(execs) > 0 {
						break
					}
				}
			}
		}()
	}
	for _, p := range ordered {
		if budgetHi.Load() {
			break
		}
		vwork <- p
	}
	close(vwork)
	vwg.Wait()
	res.BudgetHit = budgetHi.Load()

	// 按 (页面, sink) 去重, 每种数据流留一条证据。
	merged := map[string]verified{}
	var order []string
	for _, v := range results {
		key := v.page + "|" + normalizeSink(v.sink)
		if prev, ok := merged[key]; ok {
			// 执行过的证据优先。
			if v.exec && !prev.exec {
				merged[key] = v
			}
			continue
		}
		merged[key] = v
		order = append(order, key)
	}
	// 排序之后再产出: 顺序固定, 同一次扫描的输出才能复现。
	sort.Strings(order)

	// 每种数据流模式最多报几条。
	//
	// 站点的页面通常由同一套模板生成, 同一条数据流会在几十个页面上重复。
	// 实测一个站点的 76 个页面上, 同一条"URL 反映射进 a.href"的数据流
	// 被确认了 61 次 —— 那是同一个根因, 不是 61 个漏洞。
	// rscan 对 DOM 结果也是这么处理的 (每种模式留 4 条), 这里沿用同一口径,
	// 折叠掉的条数如实报出来, 免得被当成漏扫。
	patternCount := map[string]int{}
	for _, k := range order {
		v := merged[k]
		if v.exec {
			res.Executed++
		} else {
			res.Verified++
		}
		pattern := normalizeSink(v.sink) + "|" + v.source
		if patternCount[pattern] >= maxPerPattern {
			res.Folded++
			continue
		}
		patternCount[pattern]++
		if len(res.Findings) >= opt.MaxFindings {
			res.Folded++
			continue
		}
		res.Findings = append(res.Findings, buildFinding(v, byPage[v.page]))
	}
	logf("DOM 运行时验证: %d 次访问, 确认 %d 条数据流到达危险接收点, 其中 %d 条实际执行",
		res.Visits, res.Verified, res.Executed)
	if res.Folded > 0 {
		logf("         另有 %d 条是同一种数据流在别的页面上的重复实例, 已折叠 (每种留 %d 条)",
			res.Folded, maxPerPattern)
	}
	if res.BudgetHit {
		logf("DOM 运行时验证: 访问次数上限 (%d) 用完, 后面还有页面没验", opt.Visits)
	}
	return res
}

// maxPerPattern 是同一种"输入源 -> 接收点"数据流最多报几条。
const maxPerPattern = 4

// normalizeSink 把带参数后缀的 sink 名归并到同一类, 用于去重。
// setAttribute:onerror 与 setAttribute:onload 是同一种写法的两个实例。
func normalizeSink(s string) string {
	if i := strings.IndexByte(s, ':'); i > 0 {
		return s[:i]
	}
	return s
}

func trimEv(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 220 {
		v = v[:220] + "..."
	}
	return v
}

// ---- 页面与脚本抓取 ----

type pdata struct {
	url     string
	html    string
	scripts []string
}

// fetchPageScripts 取一个页面和它引用的站内脚本。
//
// 脚本只取同源的前几个: 一份打包产物动辄几兆, 全取会把请求预算吃光,
// 而数据流大多在应用自己的代码里 (第三方库由 rscan 的 gadget 那一路管)。
func fetchPageScripts(ctx context.Context, cfg *config.Config, cli *httpx.Client, page string, maxScripts int) (pdata, bool) {
	var out pdata
	resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: page})
	if err != nil || resp == nil || resp.Blocked {
		return out, false
	}
	if !resp.IsHTML() || len(resp.Body) == 0 {
		return out, false
	}
	out.url = resp.URL
	out.html = resp.Text()

	base, err := url.Parse(resp.URL)
	if err != nil {
		return out, true
	}
	var srcs []string
	for _, s := range scriptSrcs(out.html) {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(u)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(abs.Host, base.Host) {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(abs.Path), ".js") {
			continue
		}
		srcs = append(srcs, abs.String())
	}
	for i, s := range dedupeStrings(srcs) {
		if i >= maxScripts || ctx.Err() != nil {
			break
		}
		if !cfg.InScope(s) {
			continue
		}
		js, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: s})
		if err != nil || js == nil || js.Blocked || len(js.Body) == 0 {
			continue
		}
		if len(js.Body) > 4<<20 {
			continue
		}
		out.scripts = append(out.scripts, js.Text())
	}
	return out, true
}

// scriptSrcs 取页面里的 <script src>。
func scriptSrcs(body string) []string {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "script") {
			for _, a := range n.Attr {
				if strings.EqualFold(a.Key, "src") && a.Val != "" {
					out = append(out, a.Val)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// ---- 候选 taint 构造 ----

type candidate struct {
	url     string
	taint   string
	source  string
	sources Sources
	route   string
}

// taintRaw 是污点串。用字母加数字, 不含特殊字符 —— 这一步只判断
// "数据有没有流到危险接收点", 掺进尖括号只会被 WAF 拦下, 让判定无从进行。
const taintRaw = "r1xssq7z9k"

// encodeFragment 只对会切断 URL 的字符做最小转义, 其余原样保留:
// 片段里的 & 和 = 对页面解析参数是有意义的, 全量转义会让参数认不出来。
func encodeFragment(s string) string {
	r := strings.NewReplacer(" ", "%20", "#", "%23", "<", "%3C", ">", "%3E", `"`, "%22", "'", "%27")
	return r.Replace(s)
}

// candidatesFor 为一个页面构造若干"污点注入位置"。
//
// 每个候选都是"把污点放进某个输入源, 然后打开这个页面"。
// 之所以要多个候选而不是一个: DOM 型的输入源有六类, 页面读哪一类是它自己的事,
// 位置放错了一个都测不出来。顺序按经验排 —— 片段类最常见, 其次是查询串,
// 然后是 window.name / storage / history.state / postMessage 这几个
// 必须在页面脚本之前布置好的。
func candidatesFor(page string, leads []Finding) []candidate {
	var out []candidate
	base := stripFragment(page)

	// 静态线索告诉我们这个页面读的是哪一类源, 据此把对应的候选排到前面。
	preferFragment, preferQuery := false, false
	for _, l := range leads {
		switch l.Source {
		case "location.hash", "location.href", "document.URL":
			preferFragment = true
		case "location.search", "URLSearchParams":
			preferQuery = true
		}
	}

	fragCand := func(frag string) candidate {
		return candidate{url: base + frag, taint: taintRaw, source: "location.hash"}
	}
	queryCand := func(name string) candidate {
		u, err := url.Parse(base)
		if err != nil {
			return candidate{}
		}
		q := u.Query()
		q.Set(name, taintRaw)
		u.RawQuery = q.Encode()
		return candidate{url: u.String(), taint: taintRaw, source: "location.search"}
	}

	fragments := []string{
		"#" + taintRaw,
		"#?q=" + taintRaw,
		"#" + encodeFragment("/"+taintRaw),
		"#!" + encodeFragment("/"+taintRaw),
		"#" + encodeFragment("?"+taintRaw+"="+taintRaw),
	}
	queries := []string{"q", "search", "name", "id", "url", "redirect", "callback", "msg", "html"}

	add := func(c candidate) {
		if c.url == "" || c.taint == "" {
			return
		}
		out = append(out, c)
	}
	if preferQuery && !preferFragment {
		for _, n := range queries[:3] {
			add(queryCand(n))
		}
		for _, f := range fragments[:3] {
			add(fragCand(f))
		}
	} else {
		for _, f := range fragments {
			add(fragCand(f))
		}
		for _, n := range queries[:3] {
			add(queryCand(n))
		}
	}

	// 非 URL 源。
	out = append(out, candidate{
		url: base, taint: taintRaw, source: "window.name",
		sources: Sources{Name: taintRaw},
	})
	out = append(out, candidate{
		url: base, taint: taintRaw, source: "localStorage/sessionStorage",
		sources: Sources{Storage: taintRaw},
	})
	out = append(out, candidate{
		url: base, taint: taintRaw, source: "history.state",
		sources: Sources{State: taintRaw},
	})
	out = append(out, candidate{
		url: base, taint: taintRaw, source: "postMessage",
		sources: Sources{Message: taintRaw},
	})
	return out
}

func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// ---- 发现构造 ----

// leadsToFindings 把没有经过浏览器验证的静态线索交出去。
//
// 它们的置信度是 possible, 严重级别 Medium —— 静态数据流只是
// "代码里看着像", 不能当漏洞报。
func leadsToFindings(leads []Finding, max int) []*model.Finding {
	var out []*model.Finding
	seen := map[string]bool{}
	for _, l := range leads {
		if len(out) >= max {
			break
		}
		if seen[l.Key()] {
			continue
		}
		seen[l.Key()] = true
		out = append(out, &model.Finding{
			ID:         domID(l.Page, l.Sink, l.Source, "lead"),
			Kind:       model.KindDOM,
			Severity:   model.SevMedium,
			Confidence: model.ConfPossible,
			URL:        l.Page,
			Method:     http.MethodGet,
			Location:   domLocation(l.Source),
			Param:      l.Source,
			Context:    ctxForKind(l.Kind),
			Evidence:   l.Snippet,
			DOMSink:    l.Sink,
			DOMSource:  l.Source,
			Remediation: "静态数据流: 脚本里 " + l.Source + " 的值经过变量中转落到了 " +
				l.Sink + "。未在浏览器中验证, 需要手工确认。",
			DetectedAt: time.Now(),
		})
	}
	return out
}

// buildFinding 把一条浏览器验证过的数据流变成报告条目。
func buildFinding(v verified, leads []Finding) *model.Finding {
	kind := "html"
	for _, l := range leads {
		if l.Sink == v.sink {
			kind = l.Kind
			break
		}
	}
	sev := model.SevHigh
	conf := model.ConfProbable
	note := "污点已确认到达危险接收点 (浏览器运行时钩子记录), 但未观察到脚本执行。"
	if v.exec {
		sev = model.SevCritical
		conf = model.ConfConfirmed
		note = "污点触发的代码在浏览器中确实执行了 (钩子与浏览器级对话框事件双重确认)。"
	}
	return &model.Finding{
		ID:         domID(v.page, v.sink, v.source, string(conf)),
		Kind:       model.KindDOM,
		Severity:   sev,
		Confidence: conf,
		URL:        v.page,
		Method:     http.MethodGet,
		Location:   domLocation(v.source),
		Param:      v.source,
		Payload:    taintRaw,
		Context:    ctxForKind(kind),
		Evidence:   v.evidence,
		ProbeURL:   v.poc,
		DOMSink:    v.sink,
		DOMSource:  v.source,
		Remediation: "接收点 " + v.sink + " 收到了来自 " + v.source + " 的数据。" + note +
			" 修法: 不要用字符串拼接构造 HTML 或代码; 写文本用 textContent, " +
			"必须插入 HTML 时走 DOMPurify 这类经过校验的净化库。",
		DetectedAt: time.Now(),
	}
}

// domID 生成一个稳定的发现编号。
func domID(page, sink, source, stage string) string {
	h := 0
	for _, s := range []string{page, sink, source, stage} {
		for i := 0; i < len(s); i++ {
			h = h*131 + int(s[i])
		}
	}
	if h < 0 {
		h = -h
	}
	return fmt.Sprintf("r1-dom-%06x", h%0xffffff)
}

// domLocation 把输入源映射到模型的参数位置。
func domLocation(source string) model.ParamLocation {
	switch source {
	case "location.hash", "location.href", "document.URL", "location.pathname":
		return model.LocFragment
	case "location.search", "URLSearchParams":
		return model.LocQuery
	case "document.cookie":
		return model.LocCookie
	}
	return model.LocBrowser
}

// ctxForKind 把 sink 类别映射到模型的语法上下文。
func ctxForKind(kind string) model.Context {
	switch kind {
	case "js":
		return model.CtxScriptBlock
	case "url":
		return model.CtxURLAttr
	}
	return model.CtxHTMLText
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
