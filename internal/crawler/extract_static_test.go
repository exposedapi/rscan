package crawler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 静态资源不该被当成页面收进来。
//
// 实测 24 个真实页面: 提取出的 2567 条链接里 171 条是 .css/.png/.ico/.woff2/.pdf 这类
// 后缀, 另有 25 条是 <img data-src> 指向的图片代理地址。它们被抓回来什么也读不出,
// 却和页面一样占请求预算、占浏览器渲染名额, ?v=3 这种缓存戳还会被登记成注入点。
// 这里按标签和 rel 认, 不做内容类型过滤 —— 没有参数的 JSON 接口必须继续留在 Pages() 里。

// 样式表、图标、字体预加载、懒加载图片、pdf/zip/mp4、内联脚本里的静态路径: 一条都不该出来。
//
// 第四轮改动: 原来这里还有几条"路径没有静态后缀"的 (/s/css2?family=、/s/favicon、/s/apple-pre、
// /s/preload-style?x=1、/s/hero?w=800、/s/clip?id=1) 和一条带真参数的 (/s/pic.PNG?x=1), 也断言不收 ——
// 但它们是动态端点 / 带真参数的地址, 改动之前 (BEFORE) 抓、参数也测, 丢掉就是覆盖面变小
// (第三轮复审 S6 证明)。它们挪到 extract_staticquery_test.go 断言"必须收"。
// 这里只留"静态后缀且没有真参数 (无查询串, 或查询串里全是缓存戳)"的, 仍然一条都不该出来。
func TestStaticAssetLinksAreNotExtracted(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/s/site.css?v=3">
<link rel="stylesheet" href="/s/site2.css">
<link rel="icon" href="/s/fav.png?ver=2">
<link rel="shortcut icon" href="/s/fav.ico">
<link rel="apple-touch-icon" href="/s/apple.png">
<link rel="apple-touch-icon-precomposed" href="/s/apple-pre.png">
<link rel="mask-icon" href="/s/mask.svg" color="#000">
<link rel="preload" as="font" href="/s/f.woff2" crossorigin>
<link rel="preload" as="style" href="/s/preload-style.css?v=9&t=1690000000">
<link rel="preload" as="image" href="/s/hero.webp?_=17">
<link rel="prefetch" as="video" href="/s/clip.mp4">
</head><body>
<img data-src="/s/lazy.jpg">
<img data-src="/s/img-proxy?url=abc&w=100">
<video data-src="/s/movie?id=9"></video>
<source data-src="/s/src-tag?id=9">
<a href="/s/doc.pdf">p</a><a href="/s/dl.zip">z</a><a href="/s/clip.mp4">v</a>
<a href="/s/pic.PNG?_=1690000000">upper</a>
<script>var i="/s/logo.png";var j="/s/inline.css";var k="/s/real?page=1";</script>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{
		"site.css", "site2.css", "fav.png", "fav.ico", "apple.png", "apple-pre.png", "mask.svg",
		"f.woff2", "preload-style.css", "hero.webp", "clip.mp4", "lazy.jpg",
		"doc.pdf", "dl.zip", "pic.PNG", "logo.png", "inline.css",
	} {
		for _, l := range links {
			if strings.Contains(l, bad) {
				t.Errorf("静态资源 %q 不该被当成页面, 却出现了 %s", bad, l)
			}
		}
	}
	// 动态的媒体端点 (缩略图代理、带参数的视频地址) 改动之前抓、参数也测, 这里必须照旧收:
	// 复审在一个真实门户首页上量出 25 个 img.example.com/?url=...&thumbnail=... 图片代理地址,
	// 整类丢掉就是覆盖面变小。静态后缀的 (lazy.jpg) 才在上面被挡。
	for _, want := range []string{
		"https://a.com/s/img-proxy?url=abc&w=100", "https://a.com/s/movie?id=9", "https://a.com/s/src-tag?id=9",
	} {
		if !hasLink(links, want) {
			t.Errorf("动态的媒体端点 %s 改动之前会抓, 不能丢: %v", want, links)
		}
	}
	// 同一段内联脚本里的真接口不受影响
	if !hasLink(links, "https://a.com/s/real?page=1") {
		t.Errorf("内联脚本里的真实接口丢了: %v", links)
	}
}

// 后缀在 staticSuffixes 里, 但抓回来有用的三种必须留着:
// .js 会被当文本挖, .svg 可以是动态生成的 (直接访问时浏览器会执行里面的脚本),
// .map 里是未压缩的源码。另外没有静态后缀的 JSON/XML 接口也不能动。
func TestLiveResourcesKeptDespiteStaticSuffix(t *testing.T) {
	body := `<html><head>
<link rel="modulepreload" href="/s/chunk-abc.js">
<link rel="preload" as="script" href="/s/pre.js">
<link rel="preload" as="fetch" href="/s/pre-fetch?id=1" crossorigin>
<link rel="prefetch" href="/s/next-chunk.js">
<script src="/s/app.js"></script>
</head><body>
<a href="/s/lib.js">l</a>
<a href="/s/chart.svg?title=x">svg</a>
<a href="/s/app.js.map">map</a>
<a href="/s/api/list.json">json</a>
<a href="/s/feed.xml">xml</a>
<script>var a="/s/inline-app.js";var b="/s/dyn.svg?t=1";</script>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	for _, want := range []string{
		"https://a.com/s/chunk-abc.js", "https://a.com/s/pre.js", "https://a.com/s/pre-fetch?id=1",
		"https://a.com/s/next-chunk.js", "https://a.com/s/lib.js", "https://a.com/s/chart.svg?title=x",
		"https://a.com/s/app.js.map", "https://a.com/s/api/list.json", "https://a.com/s/feed.xml",
		"https://a.com/s/inline-app.js", "https://a.com/s/dyn.svg?t=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("不该丢的地址 %s 没了, 实际 %v", want, info.Links)
		}
	}
	// <script src> 走的是另一条通路, 不受影响
	if len(info.Scripts.External) != 1 || info.Scripts.External[0] != "https://a.com/s/app.js" {
		t.Errorf("外链脚本被动到了: %v", info.Scripts.External)
	}
}

// <link> 里真正有价值的那些 rel 一个都不能少。
//
// hreflang 指向区域子域 (每个都是一整套应用), canonical/next/prev 是分页与规范地址,
// amphtml 是另一份渲染, manifest/search 是描述文件, shortlink 是短链。
// dns-prefetch/preconnect 也留着: href 是主机根地址而不是资源文件,
// 单主机扫描里指向别的主机的会被作用域拦掉, 同一通配范围内的却可能是一台独立主机。
func TestLinkRelsWorthFollowingAreKept(t *testing.T) {
	body := `<html><head>
<link rel="alternate" hreflang="de" href="https://de.a.com/">
<link rel="alternate" type="application/rss+xml" href="/s/feed">
<link rel="canonical" href="/s/canon">
<link rel="amphtml" href="/s/amp">
<link rel="next" href="/s/p2">
<link rel="prev" href="/s/p0">
<link rel="manifest" href="/s/manifest">
<link rel="search" type="application/opensearchdescription+xml" href="/s/os">
<link rel="shortlink" href="/s/short?p=1">
<link rel="preload" as="fetch" href="/s/pl-fetch">
<link rel="preload" as="document" href="/s/pl-doc">
<link rel="preload" href="/s/pl-noas">
<link rel="prefetch" href="/s/pf-noas">
<link rel="dns-prefetch" href="https://api.a.com/">
<link rel="preconnect" href="https://cdn.a.com/">
<link href="/s/norel">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://de.a.com/", "https://a.com/s/feed", "https://a.com/s/canon", "https://a.com/s/amp",
		"https://a.com/s/p2", "https://a.com/s/p0", "https://a.com/s/manifest", "https://a.com/s/os",
		"https://a.com/s/short?p=1", "https://a.com/s/pl-fetch", "https://a.com/s/pl-doc",
		"https://a.com/s/pl-noas", "https://a.com/s/pf-noas", "https://api.a.com/", "https://cdn.a.com/",
		"https://a.com/s/norel",
	} {
		if !hasLink(links, want) {
			t.Errorf("rel 值得跟的 %s 丢了, 实际 %v", want, links)
		}
	}
}

// rel 是空格分隔的多值, 大小写不敏感; as 也一样。
func TestLinkRelIsParsedAsTokens(t *testing.T) {
	body := `<html><head>
<link rel="SHORTCUT ICON" href="/s/t1.ico">
<link rel="alternate stylesheet" title="dark" href="/s/t2.css">
<link rel="Stylesheet" href="/s/t3.css">
<link rel="preload" AS="FONT" href="/s/t4.woff2">
<link rel="  prefetch  " as=" image " href="/s/t5.png">
<link rel="alternate" hreflang="fr" href="/s/keep-fr">
<link rel="canonical alternate" href="/s/keep-both">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, bad := range []string{"/s/t1.ico", "/s/t2.css", "/s/t3.css", "/s/t4.woff2", "/s/t5.png"} {
		for _, l := range links {
			if strings.HasSuffix(l, bad) {
				t.Errorf("rel/as 多值或大小写没认出来, %s 不该出现", l)
			}
		}
	}
	for _, want := range []string{"https://a.com/s/keep-fr", "https://a.com/s/keep-both"} {
		if !hasLink(links, want) {
			t.Errorf("该留的 %s 被误伤了: %v", want, links)
		}
	}
}

// 媒体标签上: 老的那九个名字 (data-src、data-url、data-href ……) 照旧收 (动态的有参数的就是真端点;
// 静态图片由静态后缀过滤挡掉), 新加的"名字后缀"来源 (data-image-url 之类) 才排除媒体标签。
func TestMediaTagDataAttrsKeepPreRoundBehaviour(t *testing.T) {
	body := `<html><body>
<img data-src="/s/m1?id=1" data-url="/s/m2?id=1" data-href="/s/m3" data-image-url="/s/m4?id=1">
<picture><source data-src="/s/m5?id=1"><img data-original="/s/m6"></picture>
<video data-src="/s/m7?id=1"><track data-url="/s/m8?id=1"></video>
<audio data-src="/s/m9?id=1"></audio>
<iframe data-src="/s/keep-iframe?id=1"></iframe>
<div data-src="/s/keep-div?id=1" data-search-url="/s/keep-div-search?id=1"></div>
<a href="/s/plain" data-url="/s/keep-a?id=1">x</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, l := range links {
		// 新来源 (名字后缀) 在媒体标签上不收; data-original 不在老名单里也不收
		for _, bad := range []string{"/s/m4", "/s/m6"} {
			if strings.Contains(l, bad) {
				t.Errorf("媒体标签上的 %s 不在老名单里, 不该被收: %s", bad, l)
			}
		}
	}
	for _, want := range []string{
		"https://a.com/s/m1?id=1", "https://a.com/s/m2?id=1", "https://a.com/s/m3", "https://a.com/s/m5?id=1",
		"https://a.com/s/m7?id=1", "https://a.com/s/m8?id=1", "https://a.com/s/m9?id=1",
		"https://a.com/s/keep-iframe?id=1", "https://a.com/s/keep-div?id=1",
		"https://a.com/s/keep-div-search?id=1", "https://a.com/s/keep-a?id=1", "https://a.com/s/plain",
	} {
		if !hasLink(links, want) {
			t.Errorf("非媒体标签上的 %s 丢了: %v", want, links)
		}
	}
}

// 对照: 拦静态资源不能误伤其他来源。这一页覆盖 Extract 全部的链接来源,
// 输出 (含顺序) 必须和改动前逐字一致。
func TestExtractOtherSourcesUnchangedByStaticFilter(t *testing.T) {
	body := `<html><head>
<base href="/app/">
<meta http-equiv="refresh" content="5;url=/s/refresh">
<link rel="alternate" hreflang="en" href="https://en.a.com/">
<link rel="canonical" href="/s/canon">
</head><body>
<a href="rel-page?x=1">a</a>
<area href="/s/area">
<iframe src="/s/frame?f=1"></iframe>
<object data="/s/obj.htm"></object>
<embed src="/s/emb.htm">
<div data-href="/s/d-href" data-url="/s/d-url?u=1" data-route="/s/d-route"></div>
<button onclick="location.href='/s/onclick?o=1'">b</button>
<noscript><a href="/s/noscript">n</a></noscript>
<!-- <a href="/s/commented?c=1">old</a> -->
<form action="/s/form-get" method="get"><input name="q"></form>
<script>var u="/s/inline?i=1";</script>
<a href="rel-page?x=1">dup</a>
<a href="mailto:x@y.z">m</a><a href="javascript:void(0)">j</a>
</body></html>`
	info := Extract(mustURL(t, "https://a.com/"), []byte(body))
	want := []string{
		"https://a.com/s/refresh",
		"https://en.a.com/",
		"https://a.com/s/canon",
		"https://a.com/app/rel-page?x=1",
		"https://a.com/s/area",
		"https://a.com/s/frame?f=1",
		"https://a.com/s/obj.htm",
		"https://a.com/s/emb.htm",
		"https://a.com/s/d-href",
		"https://a.com/s/d-url?u=1",
		"https://a.com/s/d-route",
		"https://a.com/s/onclick?o=1",
		"https://a.com/s/noscript",
		"https://a.com/s/commented?c=1",
		"https://a.com/s/inline?i=1",
	}
	if strings.Join(info.Links, "\n") != strings.Join(want, "\n") {
		t.Errorf("链接来源的输出变了\n实际: %q\n期望: %q", info.Links, want)
	}
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://a.com/s/form-get" {
		t.Errorf("表单被动到了: %v", formActions(info))
	}
}

// inertAssetPath 的边界: 只看路径, 大小写不敏感, 查询串里的后缀不算,
// 留下的三种 (.js/.svg/.map) 无论怎么拼都不算死资源。
func TestInertAssetPathBoundaries(t *testing.T) {
	for _, p := range []string{
		"/a.css", "/a.CSS?v=3", "https://a.com/x/y.png", "/f.woff2", "/d.pdf", "/z.zip",
		"/v.mp4", "/i.ico", "/i.jpeg", "/a.webp",
	} {
		if !inertAssetPath(p) {
			t.Errorf("%s 应当算静态资源", p)
		}
	}
	for _, p := range []string{
		"/a.js", "/a.svg", "/a.SVG?x=1", "/a.js.map", "/a.css.map", "/api/x.json", "/",
		"/search?q=/x.png", "/x.png/", "/noext", "https://a.com", "/png", "/a.png.js",
	} {
		if inertAssetPath(p) {
			t.Errorf("%s 不该算静态资源", p)
		}
	}
}

// ---------- 端到端: 真实爬虫跑一遍 ----------

// staticFarm 是一个页面里挂满静态资源的靶站, 记录每一个到达的请求。
type staticFarm struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string
}

func (f *staticFarm) hit(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, h := range f.hits {
		if h == p || strings.HasPrefix(h, p+"?") {
			return true
		}
	}
	return false
}

func newStaticFarm(t *testing.T) *staticFarm {
	t.Helper()
	f := &staticFarm{}
	mux := http.NewServeMux()
	html := func(w http.ResponseWriter, s string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(s))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			html(w, "<html><body>ok</body></html>")
			return
		}
		html(w, `<html><head>
<link rel="stylesheet" href="/assets/site.css?v=3">
<link rel="icon" href="/favicon.ico">
<link rel="apple-touch-icon" href="/apple.png">
<link rel="preload" as="font" href="/fonts/f.woff2" crossorigin>
<link rel="modulepreload" href="/chunk.js">
<link rel="alternate" hreflang="de" href="/de/home?lang=de">
<link rel="canonical" href="/canon?ref=1">
<link rel="next" href="/page/2?p=2">
<link rel="amphtml" href="/amp/home?amp=1">
</head><body>
<img data-src="/img/lazy.jpg">
<a href="/doc.pdf">pdf</a><a href="/dl.zip">zip</a>
<a href="/search?q=1">s</a>
<script>var x="/static/logo.png"; var y="/static/x.css"; var z="/api/list?page=1";</script>
</body></html>`)
	})
	ct := func(path, typ, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", typ)
			w.Write([]byte(body))
		})
	}
	ct("/assets/site.css", "text/css", "body{}")
	ct("/favicon.ico", "image/x-icon", "ico")
	ct("/apple.png", "image/png", "png")
	ct("/fonts/f.woff2", "font/woff2", "f")
	ct("/img/lazy.jpg", "image/jpeg", "j")
	ct("/doc.pdf", "application/pdf", "%PDF")
	ct("/dl.zip", "application/zip", "PK")
	ct("/static/logo.png", "image/png", "p")
	ct("/static/x.css", "text/css", "a{}")
	// 模块预加载的分块要留着: 抓回来会被当文本挖, 里面有一个只在这里出现的接口
	ct("/chunk.js", "application/javascript", `fetch("/api/from-chunk?cq=1")`)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits = append(f.hits, r.URL.RequestURI())
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func crawlStaticFarm(t *testing.T, srv *httptest.Server) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	cfg.Retries = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	c.NoFingerprint = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// 爬虫真跑一遍: 静态资源一个请求都不该发, 也不该出现在 Pages() 和注入点里;
// 该跟的 (hreflang/canonical/next/amphtml/模块预加载的分块/真实接口) 一个都不能少。
func TestCrawlerSkipsStaticAssets(t *testing.T) {
	f := newStaticFarm(t)
	c := crawlStaticFarm(t, f.srv)

	for _, p := range []string{
		"/assets/site.css", "/favicon.ico", "/apple.png", "/fonts/f.woff2", "/img/lazy.jpg",
		"/doc.pdf", "/dl.zip", "/static/logo.png", "/static/x.css",
	} {
		if f.hit(p) {
			t.Errorf("静态资源 %s 不该被当成页面去抓", p)
		}
	}
	for _, pg := range c.Pages() {
		path := strings.SplitN(pg, "?", 2)[0]
		for _, sfx := range []string{".css", ".ico", ".png", ".woff2", ".jpg", ".pdf", ".zip"} {
			if strings.HasSuffix(path, sfx) {
				t.Errorf("Pages() 里不该有静态资源: %s", pg)
			}
		}
	}
	for _, pt := range c.Points() {
		if strings.Contains(pt.Base.URL, "/assets/site.css") {
			t.Errorf("?v=3 这类缓存戳不该被登记成注入点: %s %s", pt.Name, pt.Base.URL)
		}
	}

	for _, p := range []string{
		"/de/home", "/canon", "/page/2", "/amp/home", "/search", "/api/list",
		"/chunk.js", "/api/from-chunk",
	} {
		if !f.hit(p) {
			t.Errorf("该抓的 %s 没抓到, 命中: %v", p, f.hits)
		}
	}
	// 分块里那个接口的参数也得登记成注入点 —— 这是保留 .js 的全部意义
	found := false
	for _, pt := range c.Points() {
		if pt.Name == "cq" && strings.Contains(pt.Base.URL, "/api/from-chunk") {
			found = true
		}
	}
	if !found {
		t.Error("模块预加载分块里读出的接口参数 cq 没有登记成注入点")
	}
}
