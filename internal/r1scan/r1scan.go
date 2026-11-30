// Package r1scan 把新增的三层能力绕在 rscan 既有引擎的外面。
//
// 一条硬规矩: **既有引擎一行不改**。所有新增能力都在引擎之前 (把入口找出来)
// 或之后 (对引擎找到的页面做专项检测) 发生, 引擎看到的只是"种子更多了"
// 和"报告里多了几条发现"。这样即使某一层出了意外, rscan 原本的
// 抓取、侦察、反射型/存储型/DOM 判定路径仍然按原样跑完 ——
// 新增能力只可能让结果更全, 不可能让结果更少。
//
// 流程:
//
//	阶段 0  技术指纹     认出门后面的产品, 决定后面试哪些专属路径
//	阶段 1  端点发现     词表爆破 + 软 404 标定 + 响应挖掘      (新增)
//	阶段 2  深度扩张     翻页 / 前端路由 / JSON 接口 / 分片      (新增)
//	阶段 3  预侦察       把新地址登记成注入点 (rscan 的爬虫 + 扫描器)
//	阶段 4  参数挖掘     隐藏参数名挖掘 + 反射确认               (新增)
//	阶段 5  主引擎       rscan 原本的完整流程, 种子已扩充
//	阶段 6  DOM 专项     扩展钩子 + 静态数据流 + 浏览器验证       (新增)
//	阶段 7  汇总         把两边的发现并进同一份报告
package r1scan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan/deepcrawl"
	"github.com/r1s1226/rscan/internal/r1scan/deepdom"
	"github.com/r1s1226/rscan/internal/r1scan/dirbrute"
	"github.com/r1s1226/rscan/internal/r1scan/paramine"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/scanner"
)

// Options 是新增各层的开关。默认全部打开, 每一项都能单独关掉,
// 关了之后行为与 rscan 完全一致。
type Options struct {
	// Endpoints 为真时开启主动端点发现 (词表爆破)。会显著增加请求量。
	Endpoints bool
	// DirDepth 是端点发现的递归层数。
	DirDepth int
	// EndpointShare 是端点发现最多占请求预算的百分比 (1-80)。
	EndpointShare int
	// ExtProbe 为真时对确认存在的目录补测文件扩展名 (备份文件、配置泄漏)。
	ExtProbe bool
	// Expand 为真时开启深度扩张 (翻页 / 前端路由 / JSON 接口)。
	Expand bool
	// ExpandShare 是深度扩张最多占请求预算的百分比 (1-50)。
	ExpandShare int
	// Params 为真时开启隐藏参数挖掘。
	Params bool
	// ParamShare 是参数挖掘最多占请求预算的百分比 (1-50)。
	ParamShare int
	// ParamBatch 是参数挖掘每批试几个名字。
	ParamBatch int
	// DeepDOM 为真时开启 DOM 专项检测 (扩展钩子 + 静态分析 + 浏览器验证)。
	DeepDOM bool
	// DOMShare 是 DOM 专项的浏览器访问次数占请求预算的百分比。
	DOMShare int
	// DOMMaxPages 是 DOM 专项最多看几个页面。
	DOMMaxPages int
	// DOMNoBrowser 为真时 DOM 专项只做静态分析, 不开浏览器。
	DOMNoBrowser bool
	// Words 是自定义的端点词表 (覆盖内嵌词表)。
	Words []string
}

// Additions 是全部新增层的产出与统计。
type Additions struct {
	Endpoints *dirbrute.Result
	Expand    *deepcrawl.Result
	Params    *paramine.Result
	DOM       *deepdom.ScanResult

	// ExtraFindings 是要并进最终报告的新增发现。
	ExtraFindings []*model.Finding

	// ExtraRequests 是新增各层发出的请求数 (不含浏览器自身的资源加载)。
	ExtraRequests int64
	// Techs 是阶段 0 认出来的技术 (与引擎的识别结果合并后写进报告)。
	Techs map[string]string
	// Notes 是要打印给使用者的补充说明。
	Notes []string

	// OnStage 在进入一个新阶段时回调一次。stage 是稳定的标识符
	// (fingerprint / endpoints / expand / prerecon / params / engine / dom),
	// title 是给人看的一句话。图形界面靠它把进度画成一条流水线;
	// 命令行不设置它, 一切照旧。
	OnStage func(stage, title string)
	// OnProgress 是阶段内部的进度回调, done/total 中 total 可能为 0 (未知)。
	OnProgress func(stage string, done, total int)
	// OnSubStage 报告"当前这一层内部正在做什么"。
	//
	// 为什么需要它: 主引擎内部包含抓取、逐参数侦察、DOM 检测三大块, 其中
	// DOM 检测在大站点上要跑几千个页面、占掉整轮扫描的大半时间。没有一个
	// 实时的说明, 图形界面上那一条进度会连着几十分钟一动不动 ——
	// 看着和卡死没区别, 使用者只能干等或者误以为出错了。
	//
	// text 是一句人话 (例如 "DOM 检测 128/3685"), note 是补充 (例如
	// "大站点上这一步最慢, 可以调小最多页面数")。
	OnSubStage func(stage, text, note string)
}

// subStage 报告一次子阶段。extra 为 nil 时什么也不做。
func (a *Additions) subStage(stage, text, note string) {
	if a != nil && a.OnSubStage != nil {
		a.OnSubStage(stage, text, note)
	}
}

// stage 触发一次阶段回调。extra 为 nil 时什么也不做。
func (a *Additions) stage(name, title string) {
	if a != nil && a.OnStage != nil {
		a.OnStage(name, title)
	}
}

// progress 触发一次进度回调。
func (a *Additions) progress(name string, done, total int) {
	if a != nil && a.OnProgress != nil {
		a.OnProgress(name, done, total)
	}
}

// Run 执行一次带增强的完整扫描。
//
// sink 与 engine.Run 的完全一致: 命令行和 Web 界面都可以直接调用。
// hooks 可以为 nil; 只想拿一个阶段回调时用 NewHooks 构造。
func Run(ctx context.Context, cfg *config.Config, opts engine.Options, extra Options, hooks *Additions, sink engine.Sink) (*engine.Result, *Additions, error) {
	logf := sink.Log
	add := &Additions{Techs: map[string]string{}}
	if hooks != nil {
		// 只借用回调, 产出字段由本次扫描自己填 —— 调用方传进来的
		// 可能是一个复用的空壳, 把上一次的结果留在里面只会出错。
		add.OnStage = hooks.OnStage
		add.OnProgress = hooks.OnProgress
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}

	// 新增层共用一个客户端。rscan 主引擎会自己再建一个, 这是有意的:
	// 预算、限速、在途闸门在两边各自独立, 新增层的请求量就被限制在
	// 它自己那份额度里, 不可能把主引擎的额度偷偷吃掉。
	cli := httpx.New(cfg)
	budget := cfg.MaxRequests
	if budget <= 0 {
		budget = 60000
	}

	seeds := seedsFor(cfg)
	if len(seeds) == 0 {
		return nil, add, errors.New("没有可用的起始地址")
	}

	// 子阶段回调: 界面靠它知道引擎内部现在在哪一步、正在处理第几个。
	if hooks != nil {
		add.OnSubStage = hooks.OnSubStage
	}

	// ---- 阶段 0: 技术指纹 ----
	techPaths := map[string][]string{}
	if extra.Endpoints {
		add.stage("fingerprint", "技术指纹")
		techs := fingerprintHosts(ctx, cfg, cli, seeds, logf)
		for host, tech := range techs {
			add.Techs[host] = tech
			if paths := techPathsFor(tech); len(paths) > 0 {
				techPaths[host] = paths
			}
		}
		// 这一层每个主机只发一个请求, 没有有意义的进度百分比。
		// 报一次"完成", 免得图形界面上的进度条永远停在那儿不动。
		add.progress("fingerprint", 1, 1)
	}

	// ---- 阶段 1: 端点发现 ----
	var discovered []string
	if extra.Endpoints && ctx.Err() == nil {
		share := extra.EndpointShare
		if share <= 0 {
			share = 25
		}
		dirBudget := budget * share / 100
		depth := extra.DirDepth
		if depth <= 0 {
			depth = 2
		}
		logf("")
		logf("阶段 1/6 端点发现: 用词表主动找没有链接指向的路径与接口")
		logf("         预算 %d 个请求, 最多递归 %d 层, 起始目录 %d 个", dirBudget, depth, len(seeds))
		add.stage("endpoints", "端点发现")
		add.progress("endpoints", 0, dirBudget)
		dr := dirbrute.Run(ctx, cfg, cli, dirbrute.Options{
			Seeds:       seeds,
			Words:       extra.Words,
			Budget:      dirBudget,
			Concurrency: cfg.Concurrency,
			Depth:       depth,
			Exts:        extsFor(extra.ExtProbe),
			TechPaths:   techPaths,
			// 每完成一个请求推一次进度, 让界面上的流水线真的在动。
			OnProbe: func(done int) { add.progress("endpoints", done, dirBudget) },
		}, logf)
		add.Endpoints = dr
		add.ExtraRequests += dr.Probed
		discovered = dr.URLs()
		reportEndpointPhase(dr, logf)
	}

	// ---- 阶段 2: 深度扩张 ----
	if extra.Expand && ctx.Err() == nil {
		share := extra.ExpandShare
		if share <= 0 {
			share = 10
		}
		expandBudget := budget * share / 100
		// 扩张从"起始目录 + 端点发现命中的页面"出发, 顺序把最有内容的那几个放前面。
		pageSeeds := append(append([]string{}, seeds...), discovered...)
		logf("")
		logf("阶段 2/6 深度扩张: 翻页 / 前端路由 / JSON 接口 / 按需分包")
		logf("         预算 %d 个请求, 候选地址 %d 个", expandBudget, len(pageSeeds))
		add.stage("expand", "深度扩张")
		add.progress("expand", 0, expandBudget)
		ex := deepcrawl.Run(ctx, cfg, cli, deepcrawl.Options{
			Seeds:        pageSeeds,
			Budget:       expandBudget,
			Depth:        2,
			Concurrency:  cfg.Concurrency,
			MaxFetch:     300,
			PagesPerHost: 200,
			PageProbe:    true,
			PageProbeMax: 3,
			OnFetch:      func(done int) { add.progress("expand", done, expandBudget) },
		}, logf)
		add.Expand = ex
		add.ExtraRequests += int64(ex.Stats.Fetched)
		reportExpandPhase(ex, logf)
	}

	// ---- 阶段 3: 预侦察 + 阶段 4: 参数挖掘 ----
	//
	// 这两步要拿到"新地址上的注入点", 所以先借 rscan 自己的抓取器把新地址
	// 跑一遍。用的是同一个 Crawler, 同一套作用域/危险链接/去重闸门 ——
	// 只是把起始种子换成我们新发现的那批。
	newSeeds := mergeSeeds(discovered, expandURLs(add.Expand))
	if len(newSeeds) > 0 && ctx.Err() == nil {
		logf("")
		logf("阶段 3/6 预侦察: 把 %d 个新地址跑一遍 rscan 的抓取器, 登记注入点", len(newSeeds))
		add.stage("prerecon", "预侦察")
		preCfg := *cfg
		preCfg.Targets = append([]string{}, cfg.Targets...)
		preCfg.SeedURLs = append(append([]string{}, cfg.SeedURLs...), newSeeds...)
		preCfg.MaxPages = prePageCap(len(newSeeds))
		pre := crawler.New(&preCfg, cli)
		pre.Log = sink.Verbose
		pre.NoFingerprint = true
		if err := pre.Run(ctx); err != nil && ctx.Err() == nil {
			logf("         预侦察提前结束: %v", err)
		}
		prePages := pre.Pages()
		prePoints := pre.Points()
		logf("         预侦察拿到 %d 个页面、%d 个注入点", len(prePages), len(prePoints))
		// 这一步的规模事先估不准 (要看新地址展开后有多少页), 所以只报一次完成。
		add.progress("prerecon", len(prePages), len(prePages))

		if extra.Params && ctx.Err() == nil {
			runParamPhase(ctx, cfg, cli, add, extra, budget, prePages, prePoints, sink)
		}
	}

	// ---- 阶段 5: 主引擎 ----
	//
	// 把新增层找到的地址并进种子, 其余一切照旧。
	expanded := *cfg
	expanded.SeedURLs = mergeSeeds(expanded.SeedURLs, newSeeds)
	expanded.SeedURLs = filterInScope(&expanded, expanded.SeedURLs)

	logf("")
	logf("阶段 5/6 主引擎: rscan 完整流程 (抓取 / 反射型 / 存储型 / DOM)")
	if n := len(expanded.SeedURLs) - len(cfg.SeedURLs); n > 0 {
		logf("         本次额外喂入 %d 个新入口 (原 %d 个)", n, len(cfg.SeedURLs))
	}
	add.stage("engine", "主引擎")
	res, err := engine.Run(ctx, &expanded, opts, engineStageProbe(sink, add))
	if err != nil {
		return res, add, err
	}
	if res == nil {
		return nil, add, errors.New("主引擎没有返回结果")
	}
	add.progress("engine", 1, 1)

	// ---- 阶段 6: DOM 专项 ----
	var domRes *deepdom.ScanResult
	if extra.DeepDOM && ctx.Err() == nil && len(res.Pages) > 0 {
		add.stage("dom", "DOM 专项")
		domRes = runDOMPhase(ctx, &expanded, cli, add, extra, budget, res, sink)
	}
	add.DOM = domRes

	// ---- 阶段 7: 汇总 ----
	add.stage("merge", "汇总结论")
	mergeFindings(add, res)
	rebuildReport(cfg, add, res, sink)
	add.progress("merge", 1, 1)
	reportAdditions(add, sink)
	return res, add, nil
}

// ---- 阶段 4: 参数挖掘 ----

func runParamPhase(ctx context.Context, cfg *config.Config, cli *httpx.Client, add *Additions, extra Options, budget int, pages []string, points []*model.InjectionPoint, sink engine.Sink) {
	if len(pages) == 0 {
		return
	}
	share := extra.ParamShare
	if share <= 0 {
		share = 8
	}
	paramBudget := budget * share / 100
	logf := sink.Log
	logf("")
	logf("阶段 4/6 参数挖掘: 从正文与接口文档里挖隐藏参数名, 再发出去确认")
	logf("         预算 %d 个请求, 候选页面 %d 个", paramBudget, len(pages))
	add.stage("params", "参数挖掘")
	add.progress("params", 0, paramBudget)

	// 候选页面: 先取那些"带参数或带表单"的, 它们最可能接受额外参数。
	ordered := rankParamPages(pages, points)
	if len(ordered) > 60 {
		ordered = ordered[:60]
	}

	// 取页面正文 + 接口文档, 收集候选名字。
	fetchBudget := paramBudget / 3
	if fetchBudget < 10 {
		fetchBudget = 10
	}
	pagesText := paramine.FetchPages(ctx, cfg, cli, ordered, fetchBudget, logf)
	names := paramine.Collect(pagesText)
	// 词表补上站点自己没露过面的那些名字。
	names = append(names, wordlistNames()...)
	names = dedupeKeepOrder(names)
	if len(names) > 600 {
		names = names[:600]
	}
	logf("         从 %d 个页面里挖到 %d 个候选参数名 (含词表补充)", len(pagesText), len(names))

	// 接口: 用爬到的页面地址 + 端点发现里那些非 HTML 的响应。
	endpoints := pickParamEndpoints(pages, points)
	if len(endpoints) == 0 {
		sink.Log("         没有可试探的接口, 跳过")
		return
	}
	pr := paramine.Discover(ctx, cfg, cli, paramine.Options{
		Candidates:           names,
		Endpoints:            endpoints,
		Budget:               paramBudget - len(pagesText),
		Concurrency:          cfg.Concurrency,
		Batch:                extra.ParamBatch,
		MaxParamsPerEndpoint: 40,
		OnEndpoint: func(tried int) {
			// 这一层的进度 = 取页面 + 试接口, 两者都是它花掉的请求。
			add.progress("params", len(pagesText)+tried, paramBudget)
		},
	}, logf)
	add.Params = pr
	add.ExtraRequests += pr.Requests
	for _, d := range pr.Discoveries {
		if len(d.Reflected) == 0 && len(d.Changed) == 0 {
			continue
		}
		add.Notes = append(add.Notes, fmt.Sprintf("%s 上确认存在额外参数: %s",
			d.Endpoint, strings.Join(append(append([]string{}, d.Reflected...), d.Changed...), ", ")))
	}
	if len(pr.Points) > 0 {
		// 新参数交给扫描器侦察一轮。这里直接用一个临时扫描器跑,
		// 结果并进报告 —— 引擎那一路已经在跑别的页面了, 不好中途插队。
		sc := scanner.New(cfg, cli, nil)
		sc.Log = sink.Log
		sc.Verbose = sink.Verbose
		sc.Progress = sink.ScanProgress
		sc.OnFinding = func(fd *model.Finding, _ int) {
			add.ExtraFindings = append(add.ExtraFindings, fd)
			sink.Finding(fd, 0)
		}
		logf("         正在侦察 %d 个新确认的参数 (只发无害探针)", len(pr.Points))
		sc.ScanRecon(ctx, pr.Points)
	}
}

// rankParamPages 把页面排成"最值得挖参数的在前"。
//
// 排序依据: 这个页面上已经有多少个注入点。注入点多的页面说明它接受
// 多个参数, 那么它接受额外参数的概率也大 —— 参数挖掘的收益集中在这类接口上。
func rankParamPages(pages []string, points []*model.InjectionPoint) []string {
	count := map[string]int{}
	for _, p := range points {
		if p.Base == nil {
			continue
		}
		count[stripQuery(p.Base.URL)]++
	}
	out := append([]string{}, pages...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := count[stripQuery(out[i])], count[stripQuery(out[j])]
		if a != b {
			return a > b
		}
		return out[i] < out[j]
	})
	return out
}

// pickParamEndpoints 挑出值得试探参数的接口。
func pickParamEndpoints(pages []string, points []*model.InjectionPoint) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		if u == "" || seen[u] {
			return
		}
		if strings.Contains(u, "#") {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	for _, p := range pages {
		add(stripQuery(p))
	}
	for _, pt := range points {
		if pt.Base == nil {
			continue
		}
		// 只收路径短、看着像接口的: 详情页那种带一长串 ID 的地址
		// 参数是固定的, 试额外参数没有意义。
		u := stripQuery(pt.Base.URL)
		if len(u) > 160 {
			continue
		}
		add(u)
	}
	// 接口类地址排前面。
	sort.SliceStable(out, func(i, j int) bool {
		return apiScore(out[i]) > apiScore(out[j])
	})
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

func apiScore(u string) int {
	low := strings.ToLower(u)
	score := 0
	for _, w := range []string{"/api/", "/rest/", "/graphql", "/rpc", "/json", "/service", "/v1/", "/v2/", "/data"} {
		if strings.Contains(low, w) {
			score += 3
		}
	}
	for _, w := range []string{"search", "query", "list", "filter", "upload", "callback", "redirect", "login", "sso"} {
		if strings.Contains(low, w) {
			score += 2
		}
	}
	if strings.Contains(low, "?") {
		score++
	}
	return score
}

func stripQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

// ---- 阶段 6: DOM 专项 ----

func runDOMPhase(ctx context.Context, cfg *config.Config, cli *httpx.Client, add *Additions, extra Options, budget int, res *engine.Result, sink engine.Sink) *deepdom.ScanResult {
	logf := sink.Log
	share := extra.DOMShare
	if share <= 0 {
		share = 3
	}
	maxPages := extra.DOMMaxPages
	if maxPages <= 0 {
		maxPages = 150
	}
	visits := budget * share / 100
	if visits < 50 {
		visits = 50
	}
	if visits > 1200 {
		visits = 1200
	}

	logf("")
	logf("阶段 6/6 DOM 型专项: 扩展运行时钩子 + 静态数据流 + 浏览器验证")
	logf("         最多 %d 个页面, 最多 %d 次浏览器访问", maxPages, visits)

	// 页面排序: 引擎已经做过 DOM 检测的页面放后面 (它们跑过 rscan 的钩子),
	// 有脚本的、有参数的页面放前面 —— 数据流要靠脚本, 参数要靠入口。
	pages := rankDOMPages(res.Pages, res.Points, maxPages)
	logf("         其中 %d 个页面带脚本或参数, 优先处理", min(len(pages), maxPages))

	var br *deepdom.Browser
	if !extra.DOMNoBrowser {
		b, err := deepdom.NewBrowser(ctx, cfg)
		if err != nil {
			logf("         警告: %v", err)
			logf("         DOM 专项降级为静态分析 (只给线索, 不产生 confirmed 结论)。")
		} else {
			br = b
			defer br.Close()
		}
	}
	return deepdom.Run(ctx, cfg, cli, br, deepdom.ScanOptions{
		Pages:             pages,
		MaxPages:          maxPages,
		MaxScriptsPerPage: 8,
		Verify:            br != nil,
		Visits:            visits,
		Concurrency:       cfg.Concurrency,
		Static:            true,
		MaxFindings:       80,
		OnVisit:           func(done int) { add.progress("dom", done, visits) },
		OnPhase:           func(text, note string) { add.subStage("dom", text, note) },
	}, logf)
}

// rankDOMPages 给 DOM 专项的页面排序。
func rankDOMPages(pages []string, points []*model.InjectionPoint, limit int) []string {
	pointCount := map[string]int{}
	for _, p := range points {
		if p.Base == nil {
			continue
		}
		pointCount[stripFragment(p.Base.URL)]++
	}
	// 只保留 HTML 页面 (爬虫登记的都是), 去重后按注入点数排序。
	uniq := map[string]bool{}
	var out []string
	for _, p := range pages {
		base := stripFragment(p)
		if uniq[base] {
			continue
		}
		uniq[base] = true
		out = append(out, base)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := pointCount[out[i]], pointCount[out[j]]
		if a != b {
			return a > b
		}
		return out[i] < out[j]
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// ---- 报告合并 ----

// mergeFindings 把新增发现并进主报告, 并去掉重复项。
//
// 去重口径与 rscan 一致: 同一个参数同一个上下文只报一次。
// 新增层的发现先放, 让它们排在前面 —— 它们是 rscan 原本找不到的那些。
func mergeFindings(add *Additions, res *engine.Result) {
	if res == nil || res.Report == nil {
		return
	}
	seen := map[string]bool{}
	var merged []*model.Finding
	for _, f := range add.ExtraFindings {
		k := f.FindingKey()
		if seen[k] {
			continue
		}
		seen[k] = true
		merged = append(merged, f)
	}
	for _, f := range res.Report.Findings {
		k := f.FindingKey()
		if seen[k] {
			continue
		}
		seen[k] = true
		merged = append(merged, f)
	}
	res.Report.Findings = merged
}

// rebuildReport 用合并后的发现重建报告, 并把新增层的请求量如实记进去。
//
// 统计数只有一个地方能骗人: 请求数。新增层花掉的请求也是打到目标上的流量,
// 报告里那个数字要是只算主引擎的, 使用者对"这次扫描有多重"的判断就是错的。
func rebuildReport(cfg *config.Config, add *Additions, res *engine.Result, sink engine.Sink) {
	if res == nil || res.Report == nil {
		return
	}
	old := res.Report
	s := old.Summary
	s.Requests += add.ExtraRequests
	if s.Coverage != nil && add.DOM != nil && add.DOM.BudgetHit {
		s.Coverage.BudgetExhausted = true
	}
	rep := report.Build(cfg.Targets, old.StartedAt, old.Findings, s)
	rep.Techs = old.Techs
	if rep.Techs == nil {
		rep.Techs = map[string]string{}
	}
	for host, tech := range add.Techs {
		rep.Techs[host] = tech + " (主动指纹)"
	}
	res.Report = rep
}

// reportAdditions 把新增层的战果讲清楚。
func reportAdditions(add *Additions, sink engine.Sink) {
	logf := sink.Log
	if add.Endpoints != nil {
		dr := add.Endpoints
		logf("")
		logf("端点发现小结: 试了 %d 个路径, 保留 %d 个发现, 软 404 过滤 %d 个",
			dr.Probed, len(dr.Hits), dr.Soft404)
		if dr.BudgetHit {
			logf("  提示: 这一层的预算用完了, 后面还有词没试。加大 --max-requests 或")
			logf("        调高 --endpoint-share 可以扫得更全。")
		}
	}
	if add.DOM != nil {
		d := add.DOM
		logf("DOM 专项小结: %d 个页面 %d 个脚本, 静态线索 %d 条; 浏览器访问 %d 次, "+
			"确认数据流 %d 条 (其中实际执行 %d 条)",
			d.PagesScanned, d.ScriptsScanned, len(d.Leads), d.Visits, d.Verified, d.Executed)
		if d.Folded > 0 {
			logf("  另有 %d 条是同一种数据流在别的页面上的重复实例, 已折叠 (是同一个根因, 不是这么多处漏洞)。", d.Folded)
		}
		if d.Failed > 0 {
			logf("  %d 次访问失败 (超时或浏览器异常), 那些页面这一层没有覆盖到。", d.Failed)
		}
	}
	if add.Params != nil {
		names := add.Params.AllParams()
		if len(names) > 0 {
			shown := names
			if len(shown) > 20 {
				shown = shown[:20]
			}
			logf("参数挖掘小结: 确认 %d 个额外参数被服务端接受", len(names))
			logf("  %s", strings.Join(shown, ", "))
			if len(names) > len(shown) {
				logf("  ... 另有 %d 个, 完整列表见 JSON 报告", len(names)-len(shown))
			}
		}
	}
	// 静态 DOM 线索单独交代: 它们不是漏洞, 是给人接着看的。
	if add.DOM != nil && len(add.DOM.Leads) > 0 {
		logf("")
		logf("DOM 静态数据流线索 (%d 条): 代码里 输入源 -> 危险接收点 的赋值链, 未在浏览器中验证。", len(add.DOM.Leads))
		shown := 0
		for _, l := range add.DOM.Leads {
			if shown >= 10 {
				break
			}
			shown++
			logf("  %-52s %-16s -> %-22s [%s]", shorten(l.Page), l.Source, l.Sink, l.Kind)
			if l.Snippet != "" {
				logf("      代码: %s", l.Snippet)
			}
		}
		if len(add.DOM.Leads) > shown {
			logf("  ... 另有 %d 条, 完整列表见 JSON 报告", len(add.DOM.Leads)-shown)
		}
	}
}

func shorten(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 52 {
		return u
	}
	return u[:28] + "..." + u[len(u)-21:]
}

// ---- 小工具 ----

// seedsFor 给出要爆破的起始地址: 每个目标主机一个, 外加已有的种子里的主机。
func seedsFor(cfg *config.Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return
		}
		// 同一个主机只留一条最靠根的地址: 爆破的起始目录越浅, 覆盖面越大。
		key := u.Scheme + "://" + u.Host
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, raw)
	}
	for _, t := range cfg.Targets {
		add(t)
	}
	for _, s := range cfg.SeedURLs {
		add(s)
	}
	return out
}

// expandURLs 把深度扩张的产出并成一个列表。
func expandURLs(ex *deepcrawl.Result) []string {
	if ex == nil {
		return nil
	}
	var out []string
	out = append(out, ex.URLs...)
	out = append(out, ex.HashRoutes...)
	out = append(out, ex.APIs...)
	out = append(out, ex.Pages...)
	return out
}

// prePageCap 给预侦察单独定一个页数上限。
//
// 不能跟着 --max-pages 走: 那个数是留给主引擎的, 预侦察把它用光的话
// 主引擎就什么都抓不到了。这里按新地址个数封顶, 上限 800。
func prePageCap(n int) int {
	if n > 800 {
		return 800
	}
	if n < 50 {
		return 50
	}
	return n
}

// mergeSeeds 合并两组种子, 去重并保持顺序。
func mergeSeeds(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, s := range list {
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// filterInScope 丢掉出了作用域的种子。
//
// 喂进配置的种子最终会被爬虫再过一次闸门, 但在这里先滤一遍能让
// 后面的计数 (额外喂入了多少) 说得准。
func filterInScope(cfg *config.Config, urls []string) []string {
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if cfg.InScope(u) && !cfg.IsDangerous(u) {
			out = append(out, u)
		}
	}
	return out
}

func dedupeKeepOrder(in []string) []string {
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

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func reportEndpointPhase(dr *dirbrute.Result, logf func(string, ...any)) {
	if dr == nil {
		return
	}
	kinds := map[string]int{}
	for _, h := range dr.Hits {
		kinds[h.Kind]++
	}
	keys := make([]string, 0, len(kinds))
	for k := range kinds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, kinds[k]))
	}
	logf("         结果: %s", strings.Join(parts, ", "))
	if dr.Calibrated == 0 {
		logf("         注意: 软 404 标定没有成功, 这一层的命中可能包含 catch-all 页面。")
	}
}

func reportExpandPhase(ex *deepcrawl.Result, logf func(string, ...any)) {
	if ex == nil {
		return
	}
	logf("         结果: %s", ex.Stats.Describe())
}

// extsFor 返回文件扩展名补测表。--ext-probe 关掉时返回 nil, 那一轮就只试目录词。
func extsFor(on bool) []string {
	if !on {
		return nil
	}
	return wordExts()
}
