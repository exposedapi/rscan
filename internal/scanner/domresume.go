package scanner

import (
	"context"
	"sync"
	"time"
)

// ScanDOMResume 是并行 DOM 模式下的收尾 DOM 阶段。
//
// 遍历与 ScanDOM 完全相同的目标清单和顺序 (目标仍由原样的 BuildDOMTargets 现算, 用的是最终的
// 全站排名和最终的自带名字), 对每个页面:
//   - 没有账 (没来得及提前测、队列溢出、账封顶、非 HTML 页面……): 原样的 scanDOMTarget, 整页照旧;
//   - 账作废 (提前阶段 panic 过): 同上;
//   - 提前阶段第一轮拿到的 cookie 已经过时 (默认上下文里后来多出了别的 cookie 名, 见 cookieStale):
//     第一轮用默认语义重做一次并和提前那一轮比, 一样就保留账, 不一样整页重测;
//   - 账上证明一切做完 (domNeeds 为假): 跳过;
//   - 其余: scanDOMIncremental 按账补缺 —— 最终名字里没覆盖到的 (位置, 名字) 补上,
//     提前阶段被拦 / 失败的步骤按默认语义重做。
//
// 收尾阶段用默认的 context (没有后台标记)、不受车道限制、优先级已恢复: 语义就是默认流程。
// 拿账锁时会等还在手头那一步上的提前阶段协程 (Stop 超时后可能还有), 不会两个执行者同时动一个账。
func (s *Scanner) ScanDOMResume(ctx context.Context, targets []DOMTarget, d *DOMStream) DOMStreamStats {
	if d == nil {
		s.ScanDOM(ctx, targets)
		return DOMStreamStats{}
	}
	if s.ver == nil {
		return d.Stats()
	}
	sem := make(chan struct{}, s.cfg.BrowserPool)
	var wg sync.WaitGroup

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t DOMTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			rec := d.recordFor(stripFragment(t.URL))
			if rec == nil {
				d.finalFresh.Add(1)
				s.scanDOMTarget(ctx, t)
				return
			}
			rec.mu.Lock()
			defer rec.mu.Unlock()
			if rec.poisoned {
				d.finalFresh.Add(1)
				s.scanDOMTarget(ctx, t)
				return
			}
			if d.cookieStale(ctx, t.URL, rec) {
				d.finalStale.Add(1)
				rec.reopenR1()
			}
			if !s.domNeeds(t, rec) {
				// 跳过之前先看一眼: 如果它是"因为该主机的查询串探测被停用"才留着那一轮没做,
				// 要如实记进覆盖留档。默认路径上这一轮会走到 scanDOMIncremental 里被记下,
				// 而收尾闸门直接跳过, 不在这里补就永远没人记 (报告会把缺口说成干净)。
				if s.domQueryRoundLost(t, rec) {
					s.queryRoundSkipped(hostOf(t.URL))
				}
				d.finalSkipped.Add(1)
				return
			}
			d.finalDelta.Add(1)
			s.scanDOMIncremental(ctx, t, rec, domPhase{onLoad: d.countFinalLoad})
			if rec.staleDiff {
				rec.staleDiff = false
				d.finalStaleDiff.Add(1)
			}
		}(t)
	}
	wg.Wait()
	return d.Stats()
}

// CookieViewer 是浏览器对"默认上下文里现在有哪些 cookie 名"的回答 (verify.Browser 实现它, 测试里可以是假的)。
// Gov 没有实现它时不做 cookie 过时判断 (没有独立上下文就没有这个问题)。
type CookieViewer interface {
	DefaultCookieNames(ctx context.Context, pageURL string) ([]string, error)
}

// cookieStale 判断一个提前测过第一轮的页面, 其第一轮拿到的 cookie 是否已经过时:
// 默认上下文里现在对这个页面有效的 cookie 名, 有不在提前那一轮手里的。读不出来 (出错) 按过时处理 ——
// 宁可多重做一次第一轮, 也不冒"冷着测了就当测完"的险。调用方须持有 rec.mu。
func (d *DOMStream) cookieStale(ctx context.Context, pageURL string, rec *domRecord) bool {
	if !rec.cookieKnown || !rec.r1Done || rec.abandoned {
		return false
	}
	cv, ok := d.opt.Gov.(CookieViewer)
	if !ok || d.opt.Gov == nil {
		return false
	}
	names, err := cv.DefaultCookieNames(ctx, pageURL)
	if err != nil {
		return true
	}
	for _, n := range names {
		if !containsName(rec.cookieR1, n) {
			return true
		}
	}
	return false
}

func (d *DOMStream) countFinalLoad(k domLoadKind) {
	d.finalDeltaLoads.Add(1)
	switch k {
	case loadR1:
		d.finalR1.Add(1)
	case loadFrag:
		d.finalFrag.Add(1)
	case loadMsg:
		d.finalMsg.Add(1)
	case loadQuery:
		d.finalQuery.Add(1)
	}
}

// ClassifyFinal 在收尾阶段开始前预估各有多少页面会跳过 / 只补缺口 / 整页检测, 只用于日志里的开场白。
// 账正被提前阶段的协程占着 (拿不到锁) 的算"补缺口"。
func (s *Scanner) ClassifyFinal(targets []DOMTarget, d *DOMStream) (skipped, delta, fresh int) {
	for _, t := range targets {
		rec := d.recordFor(stripFragment(t.URL))
		if rec == nil {
			fresh++
			continue
		}
		if !rec.mu.TryLock() {
			delta++
			continue
		}
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stale := d.cookieStale(cctx, t.URL, rec)
		cancel()
		switch {
		case rec.poisoned:
			fresh++
		case stale:
			delta++
		case !s.domNeeds(t, rec):
			skipped++
		default:
			delta++
		}
		rec.mu.Unlock()
	}
	return skipped, delta, fresh
}
