package engine

import (
	"context"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// 并行 DOM (--parallel-dom) 在引擎这一侧的两个小件: 能不能开, 以及收尾汇总。
// 放在单独的文件里, 默认流程的 Run 里只多几行接线。

// parallelDOMBlocker 返回并行 DOM 不能启用的原因 (空串表示可以)。
//
// 条件: 有浏览器且没关 DOM 检测; 不是"抓完再测"(顺序模式); 不是验证模式 (会发攻击载荷,
// 和抓取交织出了问题很难判断是哪一步惹的); 浏览器标签页池至少 2 个 (否则没有可让出的空位)。
func parallelDOMBlocker(opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser) string {
	switch {
	case !cfg.EnableDOM || ver == nil || browser == nil:
		return "没有可用的浏览器或已关闭 DOM 检测"
	case opts.Sequential:
		return "已选择抓完再测 (顺序模式)"
	case opts.Confirm:
		return "验证模式 (--confirm) 不并行"
	case cfg.BrowserPool < 2:
		return "浏览器标签页数只有 1, 没有可让出的空位"
	}
	return ""
}

// startParallelDOM 按条件启动并行 DOM, 返回 nil 表示没有启用 (已经记过原因)。
// 不能启用时的行为与没带这个选项完全一样。
func startParallelDOM(ctx context.Context, opts Options, cfg *config.Config, ver scanner.Verifier, browser *verify.Browser,
	sc *scanner.Scanner, cw interface {
		EnableDOMFeed()
	}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	if !opts.ParallelDOM || ctx.Err() != nil {
		return nil
	}
	if reason := parallelDOMBlocker(opts, cfg, ver, browser); reason != "" {
		sink.Log("并行 DOM 未启用: %s, 按默认流程执行 (抓取结束后再检测 DOM)。", reason)
		return nil
	}
	// Gov 只在浏览器确实存在时才赋值: 把 nil 的 *verify.Browser 塞进接口会得到一个非 nil 的接口值, 调用时才 panic。
	feed.Gov = browser
	return launchParallelDOM(ctx, cfg, sc, cw, feed, sink)
}

// launchParallelDOM 是启动的后半段 (条件已经满足, feed.Gov 已就位): 启动协调者、打开爬虫的完成页面登记、说明开了什么。
// 单独成函数是为了引擎级测试能用假浏览器驱动同一段代码。
func launchParallelDOM(ctx context.Context, cfg *config.Config, sc *scanner.Scanner, cw interface {
	EnableDOMFeed()
}, feed scanner.DOMStreamOptions, sink Sink) *scanner.DOMStream {
	dom := sc.StartDOMStream(ctx, feed)
	if dom == nil {
		return nil
	}
	cw.EnableDOMFeed() // 要在 Run 之前
	sink.Log("并行 DOM 已开启: 抓取期间提前检测已抓完的页面, DOM 结果更早出现 (最多同时占用 %d/%d 个浏览器标签页, 浏览器调度优先级降低, 提前检测在独立的浏览器上下文里进行); 没来得及测的在抓取后补测。力求覆盖与默认流程一致, 但依赖浏览器状态 (cookie、本地存储) 的页面可能多报或漏报; 抓取可能略慢。",
		dom.Lanes(), cfg.BrowserPool)
	return dom
}

// scanDOMFinal 是并行 DOM 开启时的收尾 DOM 阶段 (引擎的 DOM 型一节里 dom != nil 的那个分支)。
func scanDOMFinal(ctx context.Context, sc *scanner.Scanner, dom *scanner.DOMStream, targets []scanner.DOMTarget, sink Sink) {
	skipped, delta, fresh := sc.ClassifyFinal(targets, dom)
	sink.Log("正在检测 DOM 型 XSS, 共 %d 个页面 (其中 %d 个已提前测完直接跳过, %d 个只补缺口, %d 个照常检测)...",
		len(targets), skipped, delta, fresh)
	st := sc.ScanDOMResume(ctx, targets, dom)
	if ctx.Err() == nil {
		logParallelDOMSummary(sink, st)
	}
}

// logParallelDOMSummary 收尾阶段结束后交代并行 DOM 做了什么、补了什么。
func logParallelDOMSummary(sink Sink, st scanner.DOMStreamStats) {
	share := 0.0
	if all := st.EarlyLoads + st.FinalDeltaLoads; all > 0 {
		share = 100 * float64(st.FinalDeltaLoads) / float64(all)
	}
	sink.Log("并行 DOM 汇总: 提前测完 %d 页 (浏览器访问 %d 次, 被拦 %d 次, 失败 %d 次); 补缺口 %d 页 (访问 %d 次: 第一轮 %d, 片段 %d, 查询 %d), 补测访问占本次全部 DOM 访问的 %.1f%% (上界); 队列溢出 %d 页, 记录封顶 %d 页。",
		st.EarlyDone, st.EarlyLoads, st.EarlyBlocked, st.EarlyFailed,
		st.FinalDelta, st.FinalDeltaLoads, st.FinalR1, st.FinalFrag, st.FinalQuery, share,
		st.QueueDropped, st.RecordsCap)
	if st.FinalStale > 0 {
		sink.Log("并行 DOM: 提前检测时独立上下文拿到的 cookie 已过时的页面 %d 个, 第一轮在默认上下文里重做, 其中行为不同、整页重测的 %d 个。", st.FinalStale, st.FinalStaleDiff)
	}
}
