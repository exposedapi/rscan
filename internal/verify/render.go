package verify

import (
	"context"
	"time"

	"github.com/chromedp/chromedp"
)

// renderSettle 是等待前端框架完成首次渲染的时间。
//
// 比普通访问等得久: SPA 要先下载 bundle、执行框架初始化、再发接口请求拿数据,
// 导航栏和列表这些含链接的部分往往是最后才出现的。
const renderSettle = 2500 * time.Millisecond

// extractLinksJS 从渲染完成后的 DOM 里取出全部可跟进的地址。
//
// 取的是元素的 href 和 src 属性值, 浏览器已经把它们解析成了绝对地址,
// 省去自己拼相对路径的麻烦, 也不会算错 base 标签的影响。
const extractLinksJS = `(function () {
  var out = [];
  function push(u) {
    if (u && out.length < 800 && out.indexOf(u) === -1) { out.push(u); }
  }
  function each(sel, fn) {
    try {
      var els = document.querySelectorAll(sel);
      for (var i = 0; i < els.length; i++) { try { fn(els[i]); } catch (e) {} }
    } catch (e) {}
  }
  each("a[href]", function (el) { push(el.href); });
  each("area[href]", function (el) { push(el.href); });
  each("iframe[src]", function (el) { push(el.src); });
  each("frame[src]", function (el) { push(el.src); });
  each("form[action]", function (el) {
    push(new URL(el.getAttribute("action"), location.href).href);
  });
  return out;
})()`

// RenderLinks 渲染一个页面, 并从渲染后的 DOM 里提取链接。
//
// 现代前端把整个站点做成一个空壳: 服务端返回的 HTML 只有一个挂载点和一段
// bundle 引用, 导航、列表、详情页地址全都是 JS 运行之后才生成的。
// 只解析原始 HTML 的爬虫在这种站点上会一条链接都找不到, 于是整轮扫描
// 停在首页, 最后输出"未发现漏洞" —— 而它其实什么都没看到。
func (b *Browser) RenderLinks(ctx context.Context, rawURL string) ([]string, error) {
	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-b.sem }()

	tabCtx, cancelTab, err := b.newTab(ctx)
	if err != nil {
		return nil, err
	}
	defer cancelTab()

	timeout := b.cfg.Timeout + renderSettle
	if timeout < 25*time.Second {
		timeout = 25 * time.Second
	}
	runCtx, cancelRun := context.WithTimeout(tabCtx, timeout)
	defer cancelRun()

	var links []string
	tasks := b.authTasks(rawURL)
	tasks = append(tasks,
		chromedp.Navigate(rawURL),
		chromedp.Sleep(renderSettle),
		chromedp.Evaluate(extractLinksJS, &links),
	)
	if err := chromedp.Run(runCtx, tasks); err != nil {
		// 超时也可能已经渲染出一部分, 有什么就用什么
		return links, nil
	}
	return links, nil
}
