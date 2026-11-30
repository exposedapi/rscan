package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// 静态后缀带查询串、动态样式表端点: 第三轮复审 (S6) 证明"比改前更差"的一类。
//
// 静态资源不当页面抓 (extract.go accept / extractmore.go inertAssetPath、inertLink) 原来是一刀切:
// 只要路径以 .css/.png/.pdf ... 结尾就丢, 不看查询串; <link rel=stylesheet|icon|preload> 也不看地址,
// 只看 rel。可是改动之前 (BEFORE) 这些都会抓、参数也会测 ——
//
//	/img/photo.jpg?w=100      缩略图代理 (路径像静态文件, 背后是有参数的处理器; 24 页语料里 163 的
//	                          cms-bucket .jpg?imageView&thumbnail=240x240 就是)
//	/files/report.pdf?dl=1    下载处理器; 163 的带签名 pdf (Signature/Expires/NOSAccessKeyId) 也是这类
//	/css.php?theme=dark       动态样式表 (rel=stylesheet, 路径没有静态后缀); ASP.NET 的
//	                          /StylesResources.axd?s=…&encoding=none、京东的 /??a.css,b.css 合并地址同理
//	/favicon.ico?x=1
//
// 复审 S6: BEFORE 独有的命中 /a.css?v=3、/css.php?theme=dark、/favicon.ico?x=1、/files/report.pdf?dl=1、
// /img/photo.jpg?w=100, 注入点 css.php query:theme、css.php path:append、favicon.ico query:x、report.pdf query:dl、
// photo.jpg query:w、a.css query:v。24 页真实语料: BASE 比 BEFORE 少 170 条链接, 其中 32 条带查询串。
//
// 规则: 静态后缀且"没有查询串, 或查询串里每个参数都是纯缓存戳"才丢 (省预算的大头照旧省: 24 页里
// 138 条无查询串的静态资源仍然不抓); 有任何一个真参数的照旧收。样式表/图标/预加载的 <link> 同理,
// 而且路径上没有静态后缀的 (css.php、/style?theme=、/favicon) 永远不丢。

// S6 夹具 (原样照抄复审的页面): 该收的四条 + 该丢的几条。
func TestStaticSuffixWithRealQueryIsKept(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/a.css?v=3">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="preload" as="font" href="/f.woff2">
<link rel="preload" as="fetch" href="/api/pre">
<link rel="canonical" href="/canon">
<link rel="alternate" hreflang="fr" href="/fr/">
<link rel="stylesheet" href="/css.php?theme=dark">
</head><body>
<a href="/files/report.pdf">pdf</a>
<a href="/files/report.pdf?dl=1">pdf</a>
<a href="/dyn.svg?x=1">svg</a>
<a href="/dl/archive.zip">zip</a>
<a href="/img/photo.jpg?w=100">jpg</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/favicon.ico?x=1", "https://a.com/css.php?theme=dark",
		"https://a.com/files/report.pdf?dl=1", "https://a.com/img/photo.jpg?w=100",
		"https://a.com/dyn.svg?x=1", "https://a.com/api/pre", "https://a.com/canon", "https://a.com/fr/",
	} {
		if !hasLink(links, want) {
			t.Errorf("BEFORE 会抓的 %s 丢了: %v", want, links)
		}
	}
	for _, bad := range []string{
		"https://a.com/a.css?v=3", "https://a.com/f.woff2", "https://a.com/files/report.pdf", "https://a.com/dl/archive.zip",
	} {
		if hasLink(links, bad) {
			t.Errorf("静态资源 (无查询串或只有缓存戳) 不该收: %s", bad)
		}
	}
}

// 对照 (控制组): 静态后缀且没有查询串的, 一个都不收 —— 这是 BASE 相对 BEFORE 省下的大头,
// 24 页真实语料里 138 条。来源覆盖 a、link、iframe、内联脚本、老的 data-* 名字、名字后缀来源。
func TestStaticWithoutQueryStillSkipped(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><head>")
	rels := []string{
		`rel="stylesheet" href="/x/a.css"`, `rel="icon" href="/x/b.ico"`, `rel="shortcut icon" href="/x/b2.png"`,
		`rel="apple-touch-icon" href="/x/c.png"`, `rel="mask-icon" href="/x/m.svg"`,
		`rel="preload" as="font" href="/x/d.woff2"`, `rel="preload" as="image" href="/x/e.jpg"`,
		`rel="preload" as="style" href="/x/f.css"`, `rel="prefetch" as="video" href="/x/g.mp4"`,
	}
	for _, r := range rels {
		fmt.Fprintf(&b, "<link %s>\n", r)
	}
	b.WriteString(`</head><body>
<a href="/x/h.png">a</a><a href="/x/i.pdf">a</a><a href="/x/j.zip">a</a><a href="/x/k.mp3">a</a>
<a href="/x/l.woff">a</a><a href="/x/m.ttf">a</a><a href="/x/n.eot">a</a><a href="/x/o.gif">a</a><a href="/x/p.webm">a</a>
<iframe src="/x/q.jpeg"></iframe>
<img data-src="/x/r.jpg"><div data-url="/x/s.webp"></div><div data-search-url="/x/t.png"></div>
<script>var a="/x/u.css", b="/x/v.png?v=3";</script>
</body></html>`)
	links := linksOf(t, "https://a.com/", b.String())
	if len(links) != 0 {
		t.Errorf("静态后缀且没有真参数的一条都不该收, 实际 %d 条: %v", len(links), links)
	}
}

// 缓存戳名单钉死: 改它就是改"哪些查询参数算缓存戳", 要连注释里的依据一起改。
// 名单宁窄勿宽 —— 多放一个名字 = 多丢一类可能是真参数的地址。
func TestCacheBusterNamesArePinned(t *testing.T) {
	want := []string{
		"_", "build", "bust", "cache", "cachebust", "cachebuster", "cb", "hash", "mtime", "nocache",
		"r", "random", "rev", "revision", "rnd", "stamp", "t", "time", "timestamp", "ts", "v", "ver", "version",
	}
	var got []string
	for k, v := range cacheBusterNames {
		if v {
			got = append(got, k)
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("缓存戳名单变了\n实际: %v\n期望: %v", got, want)
	}
	if stampTokenMaxLen != 40 {
		t.Errorf("stampTokenMaxLen 是 %d, 期望 40 (装得下 md5/sha1 十六进制摘要)", stampTokenMaxLen)
	}
	// 这些看着像缓存戳, 但常常是真参数, 不能在名单里
	for _, notBuster := range []string{
		"w", "h", "width", "height", "size", "q", "quality", "format", "fmt", "dl", "download", "id", "name", "file",
		"theme", "lang", "language", "type", "s", "o", "delta", "include", "thumbnail", "imageview", "signature",
		"expires", "token", "sig", "key", "page", "p", "x", "y", "d", "f", "a", "m", "c", "u",
	} {
		if cacheBusterNames[notBuster] {
			t.Errorf("%q 常常是真参数, 不该算缓存戳", notBuster)
		}
	}
}

// 查询串判定的边界: 全是缓存戳才算 (顺序、大小写、编码、;分隔、空段都要对)。
func TestOnlyCacheBusters(t *testing.T) {
	yes := []string{
		"", "v=3", "V=3", "ver=6.2.1", "version=1.0", "t=1690000000", "ts=1&v=2", "_=1690000000", "%5F=1",
		"rev=abc123&hash=ff", "cb=1&r=2&nocache=1", "v=3&", "&v=3", "v=3&&t=1", "v=", "v",
		// 光秃秃的缓存戳: 带数字的短串 (Drupal 的 tls2fv、v2、纯数字时间戳、点分版本、十六进制摘要)
		"tls2fv", "v2", "1690000000", "1.2.3", "a4feecea96fa", "20240101", "r5abc9", "0123456789abcdef0123456789abcdef",
		"tls2fv&v=3", "v=3;t=2",
	}
	for _, q := range yes {
		if !onlyCacheBusters(q) {
			t.Errorf("%q 全是缓存戳, 应当算", q)
		}
	}
	no := []string{
		"w=100", "dl=1", "theme=dark", "x=1", "o=search", "s=abc&encoding=none", "v=3&theme=dark", "theme=dark&v=3",
		"v=3;theme=x", "v=3&w=1", "imageView", "imageView&thumbnail=240x240", "download", "raw", "debug", "=3", "v2=1",
		"Signature=abc&Expires=1&NOSAccessKeyId=k&clickfrom=w", "delta=0&language=ko-KR&theme=geodis_ss&include=eJyN",
		// 有数字但不是缓存戳形状: 太长 / 含别的符号
		strings.Repeat("a1", 21), "a1+b2", "a1/b2", "a1:b2",
	}
	for _, q := range no {
		if onlyCacheBusters(q) {
			t.Errorf("%q 里有真参数, 不该算全是缓存戳", q)
		}
	}
}

// 光秃秃的缓存戳 (没等号的参数) 的形状: 至少一个数字, 只含字母数字和 . - _, 不超过 40 个字符。
// 纯字母的 (?imageView、?download、?raw) 是真开关, 不是缓存戳。
func TestIsStampToken(t *testing.T) {
	for _, s := range []string{"tls2fv", "v2", "1", "1.2.3", "a-1", "a_1", "ABC123", strings.Repeat("a", 39) + "1"} {
		if !isStampToken(s) {
			t.Errorf("%q 应当是缓存戳形状", s)
		}
	}
	for _, s := range []string{"", "imageView", "download", "raw", "a b1", "a1!", "a1=b", strings.Repeat("a", 40) + "1", "é1"} {
		if isStampToken(s) {
			t.Errorf("%q 不该是缓存戳形状", s)
		}
	}
}

// inertAssetPath 带查询串的边界。
func TestInertAssetPathWithQuery(t *testing.T) {
	inert := []string{
		"/a.css", "/a.css?v=3", "/a.CSS?VER=2", "https://a.com/x/y.png?t=1690000000", "/f.woff2?_=1", "/d.pdf?v=1&ts=2",
		"/i.ico?tls2fv", "/i.ico?v2", "/a.png?", "/a.png?&", "/a.css?v=3#frag",
		// 片段不算查询串的一部分 (Extract 出来的地址已经去掉了片段, 这里是函数自身的边界)
		"/a.css?tls2fv#x",
	}
	for _, p := range inert {
		if !inertAssetPath(p) {
			t.Errorf("%s 是静态资源 (无查询串或只有缓存戳), 应当丢", p)
		}
	}
	live := []string{
		"/img/photo.jpg?w=100", "/files/report.pdf?dl=1", "/favicon.ico?x=1", "/a.css?theme=dark", "/a.css?v=3&theme=dark",
		"/x.png?imageView&thumbnail=240x240", "/x.jpg?o=search", "/x.pdf?Signature=a&Expires=1", "/x.css?delta=0&language=ko",
		// 不带静态后缀的照旧不算静态资源
		"/css.php?theme=dark", "/", "/api/x?v=3", "/dl?file=a.pdf",
		// 三种留下的后缀无论怎么拼都不算
		"/a.js?v=3", "/a.svg", "/a.svg?x=1", "/a.js.map?v=1",
	}
	for _, p := range live {
		if inertAssetPath(p) {
			t.Errorf("%s 不该当静态资源丢", p)
		}
	}
}

// <link rel=stylesheet|icon|preload> 的地址: 路径上没有静态后缀的 (动态端点) 永远不丢,
// 带真参数的静态后缀也不丢; 静态后缀且无真参数的才丢。
func TestDynamicLinkHrefsAreNeverSkipped(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/css.php?theme=dark">
<link rel="stylesheet" href="/css.php?theme=dark&v=3">
<link rel="stylesheet" href="/style?theme=blue">
<link rel="stylesheet" href="/dyn/styles">
<link rel="stylesheet" href="/StylesResources.axd?s=InCMsWb%2fFH5q&encoding=none">
<link rel="stylesheet" href="https://a.com/??jdf/1.0.0/global-footer.css,jdf/1.0.0/service.css">
<link rel="stylesheet" href="/a.css?theme=dark">
<link rel="stylesheet" href="/css/curateur.css?delta=0&language=ko-KR&theme=x&include=eJyN">
<link rel="icon" href="/favicon">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="apple-touch-icon" href="/touch-icon?size=180">
<link rel="mask-icon" href="/mask?c=000">
<link rel="preload" as="image" href="/hero?w=800">
<link rel="preload" as="font" href="/fonts/roboto">
<link rel="preload" as="style" href="/preload-style?x=1">
<link rel="prefetch" as="video" href="/clip?id=1">
<link rel="stylesheet" href="/s/site.css?v=3">
<link rel="stylesheet" href="/s/site.css?tls2fv">
<link rel="icon" href="/s/fav.ico?v2">
</head><body></body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/css.php?theme=dark", "https://a.com/css.php?theme=dark&v=3", "https://a.com/style?theme=blue",
		"https://a.com/dyn/styles",
		"https://a.com/StylesResources.axd?s=InCMsWb%2fFH5q&encoding=none",
		"https://a.com/??jdf/1.0.0/global-footer.css,jdf/1.0.0/service.css",
		"https://a.com/a.css?theme=dark", "https://a.com/css/curateur.css?delta=0&language=ko-KR&theme=x&include=eJyN",
		"https://a.com/favicon", "https://a.com/favicon.ico?x=1", "https://a.com/touch-icon?size=180", "https://a.com/mask?c=000",
		"https://a.com/hero?w=800", "https://a.com/fonts/roboto", "https://a.com/preload-style?x=1", "https://a.com/clip?id=1",
	} {
		if !hasLink(links, want) {
			t.Errorf("BEFORE 会抓的动态/带真参数的 <link> 地址 %s 丢了: %v", want, links)
		}
	}
	for _, bad := range []string{"https://a.com/s/site.css?v=3", "https://a.com/s/site.css?tls2fv", "https://a.com/s/fav.ico?v2"} {
		if hasLink(links, bad) {
			t.Errorf("只有缓存戳的静态资源 <link> 不该收: %s", bad)
		}
	}
	if len(links) != 16 {
		t.Errorf("应当正好 16 条 (16 条动态/带真参数的), 实际 %d 条: %v", len(links), links)
	}
}

// 真实页面上见过的四种形状 (24 页语料): 都是 BEFORE 抓、BASE 丢、现在要回来的。
func TestRealPageShapesComeBack(t *testing.T) {
	body := `<html><head>
<link rel="stylesheet" href="/StylesResources.axd?s=InCMsWb%2fFH5qBKmNUqzKDfEPGlyzoM8RtOUEfJPD5co%3d&encoding=none">
<link rel="stylesheet" href="//misc.a.com/??jdf/1.0.0/unit/global-footer/5.0.0/global-footer.css,jdf/1.0.0/unit/service/5.0.0/service.css">
<link rel="stylesheet" href="/sites/default/files/css/css_ImEzhmEoEPqB.css?delta=0&language=ko-KR&theme=geodis_ss&include=eJyNk2Fu">
<link rel="stylesheet" href="/css/search1_260903.css?o=search">
</head><body>
<img data-src="http://cms.a.com/2025/0707/2f95.jpg?imageView&thumbnail=240x240">
<a href="https://wp.a.com/163%2Fnewcmslog%2F1Q24_Earnings.pdf?Signature=xunl6Xw7&Expires=2032411543&NOSAccessKeyId=7f81bb97&clickfrom=w_wydt">p</a>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	if len(links) != 6 {
		t.Errorf("真实页面上的六种形状都该收, 实际 %d 条: %v", len(links), links)
	}
	// 同一批里只带缓存戳的照旧丢: 某科研站 (Drupal) 的 ?tls2fv、bing 的 favicon.ico?v2、isale 的 ?v=07
	body2 := `<html><head>
<link rel="stylesheet" href="/core/misc/components/progress.module.css?tls2fv">
<link rel="stylesheet" href="/css/SYdesignStyle.css?v=07">
<link rel="icon" href="/favicon.ico?v2">
</head></html>`
	if links := linksOf(t, "https://a.com/", body2); len(links) != 0 {
		t.Errorf("只有缓存戳的静态资源不该收: %v", links)
	}
}

// 其他来源同样受益: 内联脚本里的静态路径带真参数、老 data-* 名字 (含媒体标签上的 data-src)、a、iframe。
// 动态缩略图代理 (img data-src=/photo.jpg?w=100) 改动之前抓、参数也测, 必须照旧。
func TestStaticWithRealQueryKeptFromEverySource(t *testing.T) {
	body := `<html><body>
<a href="/s/a.pdf?dl=1">a</a>
<iframe src="/s/f.png?w=5"></iframe>
<img data-src="/s/thumb.jpg?w=100&h=50">
<div data-url="/s/d.css?theme=dark"></div>
<script>var a="/s/i.png?size=big"; var b="/s/j.png?v=3";</script>
</body></html>`
	links := linksOf(t, "https://a.com/", body)
	for _, want := range []string{
		"https://a.com/s/a.pdf?dl=1", "https://a.com/s/f.png?w=5", "https://a.com/s/thumb.jpg?w=100&h=50",
		"https://a.com/s/d.css?theme=dark", "https://a.com/s/i.png?size=big",
	} {
		if !hasLink(links, want) {
			t.Errorf("带真参数的静态后缀地址 %s 丢了: %v", want, links)
		}
	}
	if hasLink(links, "https://a.com/s/j.png?v=3") {
		t.Errorf("只有缓存戳的不该收")
	}
}

// ---------- 端到端: S6 ----------

// 爬虫真跑一遍 (复审 S6 夹具): BEFORE 独有的四类命中和注入点必须回来;
// 只带缓存戳的 /a.css?v=3 和没有查询串的静态资源仍然不抓。
func TestCrawlerFetchesStaticSuffixWithRealQuery(t *testing.T) {
	var (
		mu   sync.Mutex
		hits []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><head>
<link rel="stylesheet" href="/a.css?v=3">
<link rel="icon" href="/favicon.ico?x=1">
<link rel="preload" as="font" href="/f.woff2">
<link rel="preload" as="fetch" href="/api/pre">
<link rel="canonical" href="/canon">
<link rel="alternate" hreflang="fr" href="/fr/">
<link rel="stylesheet" href="/css.php?theme=dark">
</head><body>
<a href="/files/report.pdf">pdf</a>
<a href="/files/report.pdf?dl=1">pdf</a>
<a href="/dyn.svg?x=1">svg</a>
<a href="/dl/archive.zip">zip</a>
<a href="/img/photo.jpg?w=100">jpg</a>
</body></html>`)
			return
		}
		fmt.Fprint(w, "<html><body>page "+r.URL.Path+"</body></html>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := crawlStaticFarm(t, srv)

	hit := func(p string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, h := range hits {
			if h == p {
				return true
			}
		}
		return false
	}
	for _, p := range []string{
		"/css.php?theme=dark", "/favicon.ico?x=1", "/files/report.pdf?dl=1", "/img/photo.jpg?w=100",
		"/dyn.svg?x=1", "/api/pre", "/canon", "/fr/",
	} {
		if !hit(p) {
			t.Errorf("BEFORE 会抓的 %s 没抓到, 命中: %v", p, hits)
		}
	}
	for _, p := range []string{"/a.css?v=3", "/f.woff2", "/files/report.pdf", "/dl/archive.zip"} {
		if hit(p) {
			t.Errorf("静态资源 (无查询串或只有缓存戳) %s 不该被抓", p)
		}
	}
	// 注入点: 这些参数改动之前会测, 必须回来; a.css 的 v 是纯缓存戳, 不登记 (BASE 省下的部分)
	type pt struct{ path, loc, name string }
	got := map[pt]bool{}
	for _, p := range c.Points() {
		path := p.Base.URL
		if i := strings.Index(path, "://"); i >= 0 {
			path = path[i+3:]
			if j := strings.IndexByte(path, '/'); j >= 0 {
				path = path[j:]
			}
		}
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		got[pt{path, string(p.Location), p.Name}] = true
	}
	for _, want := range []pt{
		{"/css.php", "query", "theme"}, {"/css.php", "path", "append"}, {"/favicon.ico", "query", "x"},
		{"/files/report.pdf", "query", "dl"}, {"/img/photo.jpg", "query", "w"},
	} {
		if !got[want] {
			t.Errorf("BEFORE 会登记的注入点 %v 没有: %v", want, got)
		}
	}
	if got[pt{"/a.css", "query", "v"}] {
		t.Errorf("a.css?v=3 的 v 是纯缓存戳, 不该登记成注入点")
	}
}

// ---------- 真实页面 (RSCAN_REAL_DATA/pages/p1..p8.html, 没给就跳过) ----------

// 8 张公开首页上的实测:
// BASE 比 BEFORE 少 82 条链接, 其中 17 条带查询串。本轮之后: 7 条带真参数的回来 (163 的
// cms-bucket .jpg?imageView&thumbnail=240x240 一条、带签名的 pdf 四条, 京东的 combo 样式合并地址两条),
// 剩下 10 条都是 某科研站 (Drupal) 的 .css?tls2fv —— 纯缓存戳, 照旧不抓。
// 数字随语料变化, 这里只断言"形状": 缓存戳的静态资源不出现, 真参数的回来, 名字后缀来源照旧。
func TestRealPagesStaticQueryAndDataNames(t *testing.T) {
	dir := realDataDirOrSkip(t)
	origins := map[string]string{
		"p1.html": "https://www.example.org/", "p3.html": "https://www.gov.uk/",
		"p6.html": "https://portal.example.com/", "p7.html": "https://www.jd.com/",
	}
	linksFor := func(name string) []string {
		b, err := os.ReadFile(filepath.Join(dir, "pages", name))
		if err != nil {
			t.Skipf("读不到 %s: %v", name, err)
		}
		base, _ := url.Parse(origins[name])
		return Extract(base, b).Links
	}
	total := 0
	for name := range origins {
		links := linksFor(name)
		total += len(links)
		for _, l := range links {
			if inertAssetPath(l) {
				t.Errorf("%s: 静态资源 (无查询串或只有缓存戳) 不该出现: %s", name, l)
			}
		}
	}
	t.Logf("四张页面共 %d 条链接", total)

	for _, l := range linksFor("p1.html") {
		if strings.Contains(l, ".css?tls2fv") {
			t.Errorf("p1: 只有缓存戳的样式表不该收: %s", l)
		}
	}
	p6 := linksFor("p6.html")
	signed, resize := 0, false
	for _, l := range p6 {
		if strings.Contains(l, ".pdf?Signature=") {
			signed++
		}
		if strings.Contains(l, ".jpg?imageView&thumbnail=") {
			resize = true
		}
	}
	if signed < 4 || !resize {
		t.Errorf("p6: 带签名的 pdf 应有 4 条 (实际 %d), 缩略图代理应有 1 条 (实际 %v)", signed, resize)
	}
	combo := 0
	for _, l := range linksFor("p7.html") {
		if strings.Contains(l, "360buyimg.com/") && strings.Contains(l, "??") {
			combo++
		}
	}
	if combo < 2 {
		t.Errorf("p7: 京东的 combo 样式合并地址应有 2 条, 实际 %d", combo)
	}
	p3 := linksFor("p3.html")
	for _, want := range []string{"https://www.gov.uk/api/search/autocomplete.json", "https://www.gov.uk/search/all"} {
		if !hasLink(p3, want) {
			t.Errorf("p3: gov.uk 的 data-*-url 端点 %s 丢了", want)
		}
	}
}
