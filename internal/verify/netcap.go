package verify

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// NetRequest 是页面运行期间实际发出的一个请求。
type NetRequest struct {
	Method string
	URL    string
	Type   string // 资源类型: XHR、Fetch、Document 等
}

// PageCapture 是一次带网络抓取的渲染结果。
type PageCapture struct {
	Links    []string
	Requests []NetRequest
	Blocked  bool
	Title    string
}

// CaptureNetwork 渲染页面并记录期间发出的全部网络请求。
//
// 这是"真正的爬虫能力"的关键一步, 和猜参数是两回事。
// 前端应用的接口地址和参数名写在打包产物里, 靠正则从几 MB 的压缩代码里
// 抠出来既不全也不准。而页面一跑起来, 它自己就会把真实的接口连同真实的
// 参数原原本本发出去 —— 直接听就行, 不用猜。
//
// 拿到的是确凿的端点: 方法、完整 URL、查询参数, 全是应用自己产生的。
func (b *Browser) CaptureNetwork(ctx context.Context, rawURL string) (PageCapture, error) {
	var out PageCapture

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-b.sem }()

	tabCtx, cancelTab, err := b.newTab(ctx)
	if err != nil {
		return out, err
	}
	defer cancelTab()

	var mu sync.Mutex
	seen := map[string]bool{}
	chromedp.ListenTarget(tabCtx, func(ev any) {
		e, ok := ev.(*network.EventRequestWillBeSent)
		if !ok {
			return
		}
		u := e.Request.URL
		if u == "" || strings.HasPrefix(u, "data:") || strings.HasPrefix(u, "blob:") {
			return
		}
		key := e.Request.Method + " " + u
		mu.Lock()
		defer mu.Unlock()
		if seen[key] || len(out.Requests) >= 400 {
			return
		}
		seen[key] = true
		out.Requests = append(out.Requests, NetRequest{
			Method: e.Request.Method,
			URL:    u,
			Type:   e.Type.String(),
		})
	})

	timeout := b.cfg.Timeout + renderSettle
	if timeout < 30*time.Second {
		timeout = 30 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	tasks := b.authTasks(rawURL)
	tasks = append(tasks,
		network.Enable(),
		chromedp.Navigate(rawURL),
		chromedp.Sleep(renderSettle),
		chromedp.Evaluate(extractLinksJS, &out.Links),
		chromedp.Title(&out.Title),
	)
	if err := chromedp.Run(runCtx, tasks); err != nil {
		// 超时也可能已经抓到一部分, 有什么用什么
		mu.Lock()
		defer mu.Unlock()
		return out, nil
	}
	mu.Lock()
	defer mu.Unlock()
	return out, nil
}
