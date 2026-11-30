package deepdom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/r1s1226/rscan/internal/config"
)

// Hit 是运行时钩子捕获到的一次事件。
type Hit struct {
	// Kind: sink / exec / attr / flow。
	Kind string `json:"kind"`
	// Sink 是接收点短名, 例如 innerHTML、setAttribute:onerror、eval。
	Sink string `json:"sink"`
	// Value 是传给接收点的内容。
	Value string `json:"value"`
	// Extra 是补充标记, 目前只用来标记"取值里确实带着本次的污点前缀"。
	Extra string `json:"extra"`
}

// IsExec 表示这是一次真实的代码执行, 而不是仅仅数据到达了危险位置。
func (h Hit) IsExec() bool { return h.Kind == "exec" }

// pageSnapshot 是 collectJS 的返回结构。
type pageSnapshot struct {
	Hits      []Hit  `json:"hits"`
	URL       string `json:"url"`
	Title     string `json:"title"`
	BodyLen   int    `json:"bodyLen"`
	Phase     string `json:"phase"`
	Framework string `json:"framework"`
}

// Visit 是一次页面访问的结果。
type Visit struct {
	// Hits 是钩子记录的全部事件。
	Hits []Hit
	// FinalURL 是访问结束之后浏览器实际停在的地址。
	FinalURL string
	// Title 是页面标题, 用来判断是不是被防护设备拦下了。
	Title string
	// BodyLen 是 body 的 HTML 长度。
	BodyLen int
	// Framework 是识别到的前端框架。
	Framework string
	// Blocked 表示这次访问看起来落在拦截页上。
	Blocked bool
}

// ExecHits 返回真实的执行事件。
func (v Visit) ExecHits() []Hit {
	var out []Hit
	for _, h := range v.Hits {
		if h.IsExec() {
			out = append(out, h)
		}
	}
	return out
}

// SinkHits 返回数据到达危险接收点的事件。
//
// 只保留"取值里带着本次污点前缀"的那些: 钩子是按字符串内容判断的,
// 页面自己往 innerHTML 里写静态字符串也会被记下来, 那些不是发现。
func (v Visit) SinkHits(taint string) []Hit {
	var out []Hit
	for _, h := range v.Hits {
		if h.IsExec() {
			continue
		}
		if taint == "" || strings.Contains(h.Value, taint) || strings.Contains(h.Extra, "tainted") {
			out = append(out, h)
		}
	}
	return out
}

// Sources 是要在页面脚本运行之前布置好的非 URL 输入源。
type Sources struct {
	// Name 写入 window.name。
	Name string `json:"name,omitempty"`
	// Referrer 覆盖 document.referrer。
	Referrer string `json:"referrer,omitempty"`
	// Storage 写入 localStorage 与 sessionStorage 的一批常见键。
	Storage string `json:"storage,omitempty"`
	// Cookie 写入 document.cookie 的一批常见键。
	Cookie string `json:"cookie,omitempty"`
	// State 写进 history.state。
	State string `json:"state,omitempty"`
	// Message 在页面加载完成后通过 postMessage 投递。
	Message string `json:"message,omitempty"`
}

// Empty 判断有没有需要布置的源。
func (s Sources) Empty() bool {
	return s.Name == "" && s.Referrer == "" && s.Storage == "" &&
		s.Cookie == "" && s.State == "" && s.Message == ""
}

// VisitOptions 控制一次访问的行为。
type VisitOptions struct {
	// Taint 是污点前缀。为空表示不做数据流判定, 只观察执行。
	Taint string
	// Sources 是要布置的非 URL 输入源。
	Sources Sources
	// Interact 为真时派发一轮合成交互事件。
	Interact bool
	// PushRoute 非空时在页面加载后用 pushState 切到这条路由再观察一次。
	// 单页应用的深链走的是这条路。
	PushRoute string
	// Settle 是页面加载后等待异步脚本的时间。
	Settle time.Duration
	// Timeout 是单次访问的总超时。
	Timeout time.Duration
}

// Browser 是 deepdom 自己的无头浏览器实例。
//
// 与 verify.Browser 分开是有意的: 这一层要注入自己的钩子脚本、要控制
// 导航与交互的时序, 直接改 verify 那份会动到 rscan 的既有行为。
// 代价是多一个进程, 所以默认只在 --deep-dom 打开时才启动,
// 并且全程复用同一个实例、每次访问开一个标签页。
type Browser struct {
	allocCtx    context.Context
	allocCancel context.CancelFunc
	baseCtx     context.Context
	baseCancel  context.CancelFunc
	sem         chan struct{}
	mu          sync.Mutex
	closed      bool

	cfg *config.Config
}

// NewBrowser 启动无头浏览器。调用方负责 Close。
func NewBrowser(ctx context.Context, cfg *config.Config) (*Browser, error) {
	pool := cfg.BrowserPool
	if pool < 1 {
		pool = 4
	}
	opts := []chromedp.ExecAllocatorOption{
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.Headless,
		chromedp.DisableGPU,
		chromedp.NoSandbox,
		chromedp.Flag("ignore-certificate-errors", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-translate", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("mute-audio", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("disable-popup-blocking", false),
		chromedp.Flag("disk-cache-size", "134217728"),
	}
	if cfg.BrowserPath != "" {
		opts = append(opts, chromedp.ExecPath(cfg.BrowserPath))
	}
	if cfg.UserAgent != "" {
		opts = append(opts, chromedp.UserAgent(cfg.UserAgent))
	}

	allocCtx, allocCancel := chromedp.NewExecAllocator(ctx, opts...)
	baseCtx, baseCancel := chromedp.NewContext(allocCtx)

	// 先跑一次空操作确认浏览器真的能起来。失败要立刻报出来,
	// 否则后面每一次访问都会卡到超时, 整轮扫描被拖死在这上面。
	startErr := make(chan error, 1)
	go func() { startErr <- chromedp.Run(baseCtx) }()
	select {
	case err := <-startErr:
		if err != nil {
			baseCancel()
			allocCancel()
			return nil, fmt.Errorf("deepdom 浏览器启动失败: %w", err)
		}
	case <-time.After(45 * time.Second):
		baseCancel()
		allocCancel()
		return nil, errors.New("deepdom 浏览器启动超时")
	case <-ctx.Done():
		baseCancel()
		allocCancel()
		return nil, ctx.Err()
	}
	return &Browser{
		allocCtx:    allocCtx,
		allocCancel: allocCancel,
		baseCtx:     baseCtx,
		baseCancel:  baseCancel,
		sem:         make(chan struct{}, pool),
		cfg:         cfg,
	}, nil
}

// Close 关闭浏览器。
func (b *Browser) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	b.baseCancel()
	b.allocCancel()
}

// Visit 打开一个页面并观察。
func (b *Browser) Visit(ctx context.Context, rawURL string, opt VisitOptions) (Visit, error) {
	var out Visit
	if opt.Settle <= 0 {
		opt.Settle = 1200 * time.Millisecond
	}
	if opt.Timeout <= 0 {
		opt.Timeout = b.cfg.Timeout
		if opt.Timeout < 15*time.Second {
			opt.Timeout = 15 * time.Second
		}
	}

	select {
	case b.sem <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-b.sem }()

	tabCtx, cancelTab := chromedp.NewContext(b.baseCtx)
	defer cancelTab()

	// 原生对话框兜底: 钩子接管了 alert, 但载荷若在子框架里执行,
	// 调的是那个框架自己的 alert, 父页面的钩子看不到。
	// 对话框事件是浏览器级别的, 不分框架, 用它兜底。
	var dlgMu sync.Mutex
	var dialogs []string
	chromedp.ListenTarget(tabCtx, func(ev any) {
		e, ok := ev.(*page.EventJavascriptDialogOpening)
		if !ok {
			return
		}
		dlgMu.Lock()
		if len(dialogs) < 32 {
			dialogs = append(dialogs, e.Message)
		}
		dlgMu.Unlock()
		go func() { _ = chromedp.Run(tabCtx, page.HandleJavaScriptDialog(true)) }()
	})

	runCtx, cancelRun := context.WithTimeout(tabCtx, opt.Timeout)
	defer cancelRun()

	hook := buildHook(opt.Taint, opt.Sources)

	var snap pageSnapshot
	tasks := chromedp.Tasks{}
	tasks = append(tasks, b.authTasks(rawURL)...)
	tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
		// 必须在页面任何脚本之前注入, 否则钩子装不上。
		_, err := page.AddScriptToEvaluateOnNewDocument(hook).Do(c)
		return err
	}))
	tasks = append(tasks, chromedp.Navigate(rawURL))
	if opt.PushRoute != "" {
		// 单页应用的深链: 用 pushState 切到目标路由, 再派发 popstate 与 hashchange。
		// 真实用户点导航时前端框架走的就是这条路。
		routeJSON, _ := json.Marshal(opt.PushRoute)
		tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
			js := fmt.Sprintf(`(function(){
  try {
    var r = %s;
    history.pushState(null, "", r);
    window.dispatchEvent(new PopStateEvent("popstate", { state: null }));
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } catch (e) {}
})();`, routeJSON)
			_, _, err := runtime.Evaluate(js).Do(c)
			_ = err // 路由推送失败不影响这一轮的主结论
			return nil
		}))
	}
	tasks = append(tasks, chromedp.Sleep(opt.Settle))
	if opt.Interact {
		tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
			_, _, err := runtime.Evaluate(interactionJS).Do(c)
			_ = err
			return nil
		}))
		tasks = append(tasks, chromedp.Sleep(interactDelay))
	}
	if opt.Sources.Message != "" {
		tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
			js := postMessageJS(opt.Sources.Message)
			_, _, err := runtime.Evaluate(js).Do(c)
			_ = err
			return nil
		}))
		tasks = append(tasks, chromedp.Sleep(400*time.Millisecond))
	}
	// 把阶段标记推到 after, 再读一次: after 阶段发生的写入说明它是在
	// 页面自己的脚本跑完之后才落下的 (惰性数据、二次交互触发的那一类)。
	tasks = append(tasks,
		chromedp.ActionFunc(func(c context.Context) error {
			_, _, err := runtime.Evaluate(phaseJS).Do(c)
			_ = err
			return nil
		}),
		chromedp.Sleep(150*time.Millisecond),
		chromedp.Evaluate(collectJS, &snap),
	)

	runErr := chromedp.Run(runCtx, tasks)
	out.Hits = snap.Hits
	out.FinalURL = snap.URL
	out.Title = snap.Title
	out.BodyLen = snap.BodyLen
	out.Framework = snap.Framework
	dlgMu.Lock()
	for _, m := range dialogs {
		out.Hits = append(out.Hits, Hit{Kind: "exec", Sink: "dialog", Value: m,
			Extra: tagIfTainted(m, opt.Taint)})
	}
	dlgMu.Unlock()
	out.Blocked = looksBlocked(out.Title, out.BodyLen)
	if runErr != nil && !errors.Is(runErr, context.DeadlineExceeded) {
		return out, runErr
	}
	return out, nil
}

// tagIfTainted 给对话框消息打上"带没带污点"的标记。
func tagIfTainted(msg, taint string) string {
	if taint != "" && strings.Contains(msg, taint) {
		return "tainted"
	}
	return ""
}

const interactDelay = 400 * time.Millisecond

// looksBlocked 粗判一次访问是不是落在防护设备的拦截页上。
//
// 判据刻意保守: 只看"标题命中拦截措辞"且"页面很短"。
// 只看措辞会误杀正常的错误页, 只看长度会误杀空白页。
func looksBlocked(title string, bodyLen int) bool {
	if bodyLen > 8192 {
		return false
	}
	t := strings.ToLower(title)
	for _, w := range []string{"403 forbidden", "access denied", "waf", "拦截", "拒绝访问", "安全防护", "forbidden"} {
		if strings.Contains(t, w) {
			return true
		}
	}
	return false
}

// postMessageJS 生成一段"从一个外来源投递消息"的脚本。
//
// 刻意不用 window.postMessage 直接发给自己: 自己发给自己时 e.origin 就是
// 页面自身的源, 任何来源白名单都会放行, 于是凡是不检查来源的页面都会被
// 报成漏洞。这里用一个 sandbox 且不带 allow-same-origin 的 iframe 当发送方,
// 它的源是 "null", 等同于一个外部站点 —— 只有真的不校验来源的页面才收得下。
//
// 投递期间要挂上 __r1InternalUntil: 这个 iframe 的 srcdoc 本身就是被监控的
// 接收点, 不挂的话扫描器会把自己的投递动作报成一条 DOM 漏洞。
// 实测过: 靶场的 /dom 页面上报出 "postMessage -> iframe.srcdoc",
// 看着像真阳性, 其实是我们自己写进去的 —— 假阳性比漏报更糟,
// 它会把人引去修一个根本不存在的洞。
func postMessageJS(message string) string {
	enc, _ := json.Marshal(message)
	return fmt.Sprintf(`(function () {
  try {
    var payloads = [%s,
      { data: %s, type: "message", message: %s, html: %s, content: %s }];
    var enc = JSON.stringify(payloads).replace(/</g, "\\u003c");
    window.__r1InternalUntil = Date.now() + 2500;
    var f = document.createElement("iframe");
    f.setAttribute("sandbox", "allow-scripts");
    f.style.cssText = "display:none!important;width:0;height:0;border:0";
    f.srcdoc = "<scr"+"ipt>(function(){var p="+enc+";var d=[0,250,600];" +
      "for(var i=0;i<d.length;i++){(function(ms){setTimeout(function(){" +
      "for(var j=0;j<p.length;j++){try{parent.postMessage(p[j],'*');}catch(e){}}},ms);})(d[i]);}})();</scr"+"ipt>";
    var attach = function () { try { (document.body || document.documentElement).appendChild(f); } catch (e) {} };
    if (document.body) { attach(); } else { document.addEventListener("DOMContentLoaded", attach); }
    setTimeout(function () { try { f.remove(); } catch (e) {} }, 1800);
  } catch (e) {}
})();`, enc, enc, enc, enc, enc)
}

// authTasks 把配置里的 Cookie 与请求头同步给浏览器。
//
// 不做这一步, 需要登录才能访问的页面会被重定向到登录页, 这一整层
// 就只在登录页上跑, 等于白扫。
func (b *Browser) authTasks(targetURL string) chromedp.Tasks {
	tasks := chromedp.Tasks{}
	if b.cfg == nil {
		return tasks
	}
	if len(b.cfg.Headers) > 0 {
		hdrs := network.Headers{}
		for k, v := range b.cfg.Headers {
			hdrs[k] = v
		}
		tasks = append(tasks, network.SetExtraHTTPHeaders(hdrs))
	}
	if b.cfg.Cookies != "" && targetURL != "" {
		host := hostOf(targetURL)
		if host != "" {
			secure := strings.HasPrefix(strings.ToLower(targetURL), "https://")
			for _, kv := range parseCookiePairs(b.cfg.Cookies) {
				name, value := kv[0], kv[1]
				tasks = append(tasks, chromedp.ActionFunc(func(c context.Context) error {
					return network.SetCookie(name, value).
						WithDomain(host).WithPath("/").WithSecure(secure).Do(c)
				}))
			}
		}
	}
	return tasks
}

func hostOf(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndexByte(rest, ':'); j > 0 && !strings.Contains(rest[j:], "]") {
		rest = rest[:j]
	}
	return rest
}

func parseCookiePairs(raw string) [][2]string {
	var out [][2]string
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if name == "" {
			continue
		}
		out = append(out, [2]string{name, strings.TrimSpace(kv[1])})
	}
	return out
}

// buildHook 把污点前缀与输入源映射填进钩子脚本。
func buildHook(taint string, src Sources) string {
	js := strings.ReplaceAll(hookJS, taintPlaceholder, taint)
	b, err := json.Marshal(src)
	if err != nil {
		b = []byte("{}")
	}
	return strings.ReplaceAll(js, sourcesPlaceholder, string(b))
}
