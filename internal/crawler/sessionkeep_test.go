package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// 这一组测试守的是"会话令牌只参与去重、不改写任何要抓取或要登记的 URL"。
//
// 背景: 爬虫没有 Cookie 罐, Tomcat 对无 Cookie 的客户端把会话 ID 写进每条链接
// (/list;jsessionid=8F3A...), 而且一旦会话建立, 之后每条链接带的都是同一个 ID。
// 服务端的会话状态 (比如"先看过 /list 才允许进 /private") 就靠这个 ID 接续 ——
// 令牌是爬虫唯一的会话连续性。上一版把令牌从要抓取的地址里剥掉, 后面的私有页面
// 全部 403, 整片区域连同里面的查询参数都丢了。
//
// 现在的做法: 令牌只用来算去重键。同一个页面换个令牌再出现, 只抓、只登记先到的那一个;
// 抓取用的、登记进注入点的都是服务端原样给出的带令牌地址。

var (
	c2SessRe = regexp.MustCompile(`;jsessionid=([^/?#;]*)`)
	c2AspSes = regexp.MustCompile(`^/\(S\(([^)]*)\)\)`)
)

// c2TomcatSite 模拟"会话状态存在服务端、令牌稳定"的 Tomcat 式站点。
//
//	/                  新会话, 链到 /list
//	/list              把会话标记为"看过 list", 链到 /private/report
//	/private/report    没看过 list 的会话一律 403; 链到 /private/deep?x=1
//	/private/deep      同上, 回显 x
//
// 请求带的令牌不认识 (或没带) 就新开一个会话, 和真实容器一样。
//
// mode 为 "jsessionid" 时令牌写成 /list;jsessionid=<id>, 为 "aspnet" 时写成 /(S(<id>))/list。
type c2TomcatSite struct {
	srv  *httptest.Server
	mode string

	mu       sync.Mutex
	sessions map[string]map[string]bool
	next     int
	hits     []string
	denied   int
}

func newC2TomcatSite(t *testing.T, mode string) *c2TomcatSite {
	t.Helper()
	s := &c2TomcatSite{mode: mode, sessions: map[string]map[string]bool{}}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.hits = append(s.hits, r.URL.RequestURI())
		sid, p := "", r.URL.Path
		if mode == "aspnet" {
			if m := c2AspSes.FindStringSubmatch(p); m != nil {
				sid, p = m[1], strings.TrimPrefix(p, m[0])
				if p == "" {
					p = "/"
				}
			}
		} else {
			if m := c2SessRe.FindStringSubmatch(p); m != nil {
				sid = m[1]
			}
			p = c2SessRe.ReplaceAllString(p, "")
		}
		if s.sessions[sid] == nil {
			s.next++
			sid = fmt.Sprintf("SID%04d", s.next)
			s.sessions[sid] = map[string]bool{}
		}
		sess := s.sessions[sid]
		lk := func(path string) string {
			if mode == "aspnet" {
				return "/(S(" + sid + "))" + path
			}
			return path + ";jsessionid=" + sid
		}
		gate := func() bool {
			if !sess["list"] {
				s.denied++
				http.Error(w, "session expired", http.StatusForbidden)
				return false
			}
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch p {
		case "/":
			fmt.Fprintf(w, `<html><body><a href="%s">list</a></body></html>`, lk("/list"))
		case "/list":
			sess["list"] = true
			fmt.Fprintf(w, `<html><body><a href="%s">report</a></body></html>`, lk("/private/report"))
		case "/private/report":
			if gate() {
				fmt.Fprintf(w, `<html><body>report <a href="%s?x=1">deep</a></body></html>`, lk("/private/deep"))
			}
		case "/private/deep":
			if gate() {
				fmt.Fprintf(w, `<html><body>deep %s</body></html>`, r.URL.Query().Get("x"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *c2TomcatSite) sortedPages(c *Crawler) []string {
	var out []string
	for _, p := range c.Pages() {
		p = c2AspRe.ReplaceAllString(c2SessRe.ReplaceAllString(p, ""), "")
		out = append(out, strings.ReplaceAll(p, s.srv.URL, ""))
	}
	sort.Strings(out)
	return out
}

// 令牌稳定、状态在服务端的站点: 私有区域必须照样爬得到, 里面的查询参数必须登记成注入点,
// 而且登记进去的基准地址要带着令牌 —— 扫描阶段用它发请求, 没有令牌就是 403, 等于没登记。
//
// 期望和"没有任何会话令牌处理"的原始实现完全一致 (原始实现在这个站点上抓到 4 个页面)。
func TestStableSessionTokenKeepsPrivateAreaReachable(t *testing.T) {
	for _, mode := range []string{"jsessionid", "aspnet"} {
		t.Run(mode, func(t *testing.T) {
			site := newC2TomcatSite(t, mode)
			c := c2Crawl(t, []string{site.srv.URL + "/"}, func(cfg *config.Config) { cfg.MaxPages = 300 })

			want := []string{"/", "/list", "/private/deep?x=1", "/private/report"}
			got := site.sortedPages(c)
			if strings.Join(got, " ") != strings.Join(want, " ") {
				t.Errorf("页面 %v, 期望 %v (私有区域丢了 = 会话令牌被剥掉了)", got, want)
			}
			if site.denied != 0 {
				t.Errorf("服务端对爬虫回了 %d 次 403: 爬虫请求了没带令牌的私有页面", site.denied)
			}

			var x *model.InjectionPoint
			for _, p := range c.Points() {
				if p.Location == model.LocQuery && p.Name == "x" && strings.Contains(p.Base.URL, "/private/deep") {
					x = p
				}
			}
			if x == nil {
				t.Fatal("/private/deep 上的查询参数 x 没有登记成注入点")
			}
			if !strings.Contains(x.Base.URL, ";jsessionid=SID") && !strings.Contains(x.Base.URL, "/(S(SID") {
				t.Errorf("注入点的基准地址必须原样带着令牌, 否则扫描时进不去这个页面: %s", x.Base.URL)
			}
		})
	}
}

// 起始地址是使用者从浏览器里贴来的, 上面带着会话令牌: 必须原样抓取。
// 服务端这里没有令牌就 403 —— 剥掉令牌的实现连起始页都进不去。
func TestPastedStartURLKeepsItsSessionToken(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		if !strings.Contains(r.URL.Path, ";jsessionid=PASTED1") {
			http.Error(w, "no session", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><a href="/inner;jsessionid=PASTED1?id=7">inner</a></body></html>`)
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/start;jsessionid=PASTED1"}, nil)

	mu.Lock()
	defer mu.Unlock()
	asked := false
	for _, u := range uris {
		if u == "/start;jsessionid=PASTED1" {
			asked = true
		}
	}
	if !asked {
		t.Fatalf("起始地址必须原样请求, 服务端见到: %v", uris)
	}
	if len(c.Pages()) != 2 {
		t.Errorf("应当抓到起始页和 /inner 共 2 页, 实际 %v", c.Pages())
	}
}

// 表单的提交地址上带着令牌 (服务端改写过): 注入点的基准地址必须原样保留,
// 提交地址本身也要用原样的写法去抓。
func TestFormActionKeepsSessionToken(t *testing.T) {
	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><form method="get" action="/search;jsessionid=FORM1"><input name="q" value="a"></form></body></html>`)
			return
		}
		fmt.Fprintf(w, `<html><body>results %s</body></html>`, r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	var q *model.InjectionPoint
	for _, p := range c.Points() {
		if p.Name == "q" {
			q = p
		}
	}
	if q == nil {
		t.Fatal("表单字段 q 没有登记成注入点")
	}
	if !strings.Contains(q.Base.URL, "/search;jsessionid=FORM1") {
		t.Errorf("表单注入点的基准地址必须原样带着令牌: %s", q.Base.URL)
	}
	mu.Lock()
	defer mu.Unlock()
	seen := false
	for _, u := range uris {
		if strings.HasPrefix(u, "/search;jsessionid=FORM1") {
			seen = true
		}
	}
	if !seen {
		t.Errorf("GET 表单的提交地址应当按原样抓取, 服务端见到: %v", uris)
	}
}

// 表单每个页面都带一个全新的令牌 (无 Cookie 客户端上的 Tomcat): 同一个 /search 的字段 q
// 只该登记一次, 不能每个页面一个。
func TestFormActionFreshTokenPerPageRegistersOnce(t *testing.T) {
	const n = 10
	var ctr atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.HasPrefix(r.URL.Path, "/search") {
			fmt.Fprint(w, `<html><body>results</body></html>`)
			return
		}
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="/page%d">p%d</a>`, i, i)
		}
		fmt.Fprintf(&b, `<form method="post" action="/submit;jsessionid=%X"><input name="q" value="a"></form>`, ctr.Add(1)*7919)
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	forms := 0
	for _, p := range c.Points() {
		if p.Location == model.LocForm && p.Name == "q" {
			forms++
			if !strings.Contains(p.Base.URL, ";jsessionid=") {
				t.Errorf("表单注入点要原样带令牌: %s", p.Base.URL)
			}
		}
	}
	if forms != 1 {
		t.Errorf("%d 个页面各带一个换了令牌的同一表单, 字段 q 应当只登记 1 次, 实际 %d 次", n+1, forms)
	}
}

// 令牌每条链接都换 (会话 ID 每次重发) 的站点: 抓取要有界, 而且不能靠"剥掉令牌"。
//
// 上一版靠剥令牌把它压到"页面数 x 1"; 这一版靠去重键: 同一个页面 (令牌之外的部分相同)
// 最多抓一次带令牌的写法。服务端见到的请求不超过真实页面数的两倍, 页面数和对照站点一致,
// 注入点是"每个真实页面几个", 而不是改前的两万多个。
func TestFreshTokenPerLinkStaysBounded(t *testing.T) {
	const n = 12
	stripTok := func(s string) string {
		s = c2SidRe.ReplaceAllString(s, "")
		return c2AspRe.ReplaceAllString(s, "")
	}
	for _, tc := range []struct{ mode, plain string }{
		{"jsessionid", "plain-js"},
		{"aspnet", "plain-asp"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			// 页数上限压小: 改前的放大是几何级的, 压小之后失败得又快又干净。
			tune := func(cfg *config.Config) { cfg.MaxPages = 300 }

			srv, hits := c2SessionSite(t, tc.mode, n)
			c := c2Crawl(t, []string{srv.URL + "/"}, tune)
			psrv, phits := c2SessionSite(t, tc.plain, n)
			pc := c2Crawl(t, []string{psrv.URL + "/"}, tune)

			got := hits.list()
			if max := 2 * (n + 1); len(got) > max {
				t.Errorf("%s: 服务端见到 %d 个请求, 真实页面只有 %d 个 (上限 %d): 会话令牌被当成了新页面", tc.mode, len(got), n+1, max)
			}
			perPage := map[string]int{}
			for _, u := range got {
				perPage[stripTok(u)]++
			}
			for u, k := range perPage {
				if k > 2 {
					t.Errorf("%s: 真实页面 %s 被请求了 %d 次, 同一个页面最多带令牌一次、不带令牌一次", tc.mode, u, k)
				}
			}
			if a, b := len(c.Pages()), len(pc.Pages()); a != b {
				t.Errorf("页面数 %d, 对照站点 %d", a, b)
			}
			// 注入点: 对照站点每个页面有一小撮; 这里允许多出令牌段本身带来的那几个 (ASP.NET 的
			// /(S(..))/ 是一个真实的路径段), 但不能随链接数放大。改前是两万多个。
			if a, b := len(c.Points()), len(pc.Points()); a > b+4 {
				t.Errorf("注入点 %d 个, 对照站点 %d 个: 令牌把注入点放大了", a, b)
			}
			t.Logf("%s: 请求 %d 个, 页面 %d 个, 注入点 %d 个; 对照站点 请求 %d 个, 页面 %d 个, 注入点 %d 个",
				tc.mode, len(got), len(c.Pages()), len(c.Points()), len(phits.list()), len(pc.Pages()), len(pc.Points()))
		})
	}
}

// 混合情形: 站点地图之类的来源给的是不带令牌的地址, 页面链接给的是带令牌的地址。
// 不带令牌的请求没有会话, 私有页面对它一律 403 —— 它不能顶替带令牌的那次去重,
// 否则真正带着会话的 /private/report 被当成"已经抓过"丢掉, 整片私有区域再也到不了。
// 改前 (原始实现) 两种写法各抓一次, 私有区域可达。
func TestTokenlessSeedDoesNotShadowTokenisedLink(t *testing.T) {
	for _, mode := range []string{"jsessionid", "aspnet"} {
		t.Run(mode, func(t *testing.T) {
			site := newC2TomcatSite(t, mode)
			c := c2Crawl(t, []string{site.srv.URL + "/"}, func(cfg *config.Config) {
				cfg.MaxPages = 300
				cfg.SeedURLs = []string{site.srv.URL + "/private/report"}
			})

			found := false
			for _, p := range site.sortedPages(c) {
				if p == "/private/deep?x=1" {
					found = true
				}
			}
			if !found {
				t.Errorf("不带令牌的种子 /private/report 顶掉了带令牌的链接, 私有区域没到: 页面 %v", site.sortedPages(c))
			}
		})
	}
}

// 最坏情形: 每个页面同时被"不带令牌"和"带全新令牌"两种写法链到。
// 这两种写法各占一个去重名额, 所以每个真实页面最多被抓两次 —— 这就是放大的上界,
// 不随链接数增长。改前 (原始实现) 每条带新令牌的链接都是一次新抓取。
func TestTokenlessAndTokenisedVariantsBoundedToTwoPerPage(t *testing.T) {
	const n = 8
	var ctr atomic.Int64
	hits := &c2Hits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		p := c2SidRe.ReplaceAllString(r.URL.Path, "")
		var i int
		if p != "/" {
			if _, err := fmt.Sscanf(p, "/p%d", &i); err != nil || i < 1 || i > n {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var b strings.Builder
		b.WriteString("<html><body>")
		for k := 1; k <= n; k++ {
			fmt.Fprintf(&b, `<a href="/p%d">plain</a><a href="/p%d;jsessionid=%X">tok</a>`, k, k, ctr.Add(1)*7919)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, func(cfg *config.Config) { cfg.MaxPages = 300 })

	perPage := map[string]int{}
	for _, u := range hits.list() {
		if strings.HasPrefix(u, "/p") {
			perPage[c2SidRe.ReplaceAllString(u, "")]++
		}
	}
	if len(perPage) != n {
		t.Errorf("应当抓到 %d 个真实页面, 实际 %d 个: %v", n, len(perPage), perPage)
	}
	for u, k := range perPage {
		if k > 2 {
			t.Errorf("页面 %s 被请求了 %d 次, 上界是 2 (不带令牌一次, 带令牌一次)", u, k)
		}
	}
	if got := len(c.Pages()); got > 2*n+1 {
		t.Errorf("页面 %d 个, 上界是 %d", got, 2*n+1)
	}
}

// 起始地址和喂入的种子 (使用者贴的 URL 列表、归档种子) 走的是另外两条判重路径:
// 只差会话令牌的几条, 只抓先到的一条, 原样抓取。
func TestSeedsDifferingOnlyInTokenAreFetchedOnce(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	got := c.admitSeeds([]string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list;jsessionid=BBBB",
		"https://a.example.com/list",
		"https://a.example.com/(S(one))/a.aspx",
		"https://a.example.com/(S(two))/a.aspx",
	})
	want := []string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list",
		"https://a.example.com/(S(one))/a.aspx",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("admitSeeds\n got %v\nwant %v", got, want)
	}

	var mu sync.Mutex
	var uris []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		uris = append(uris, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>x</body></html>")
	}))
	defer srv.Close()
	c2Crawl(t, []string{srv.URL + "/start;jsessionid=AAAA"}, func(cfg *config.Config) {
		cfg.SeedURLs = []string{srv.URL + "/start;jsessionid=BBBB", srv.URL + "/start;jsessionid=CCCC"}
	})
	mu.Lock()
	defer mu.Unlock()
	starts := 0
	for _, u := range uris {
		if strings.HasPrefix(u, "/start") {
			starts++
			if u != "/start;jsessionid=AAAA" {
				t.Errorf("先到的起始地址应当原样抓取, 服务端见到 %s", u)
			}
		}
	}
	if starts != 1 {
		t.Errorf("只差令牌的三个起始地址应当只抓 1 次, 实际 %d 次: %v", starts, uris)
	}
}

// collect 层的去重: 同一个页面的多个令牌变体只放行先到的那个, 而且原样放行 (带着令牌);
// 不带令牌的写法是另一个名额, 不被挤掉。
func TestCollectAdmitsFirstTokenVariantVerbatim(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	next := c.collect([]string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/list;jsessionid=BBBB",
		"https://a.example.com/(S(zzzz))/detail.aspx",
		"https://a.example.com/(S(yyyy))/detail.aspx",
		"https://a.example.com/detail.aspx",
		"https://a.example.com/list;jsessionid=CCCC?p=1", // 查询串不同, 是另一个页面
	})
	want := []string{
		"https://a.example.com/list;jsessionid=AAAA",
		"https://a.example.com/(S(zzzz))/detail.aspx",
		"https://a.example.com/detail.aspx",
		"https://a.example.com/list;jsessionid=CCCC?p=1",
	}
	if strings.Join(next, "\n") != strings.Join(want, "\n") {
		t.Errorf("待抓地址\n got %v\nwant %v", next, want)
	}
	// 第二批里同一页面的新令牌: 已经见过, 不再放行
	if again := c.collect([]string{"https://a.example.com/list;jsessionid=DDDD"}); len(again) != 0 {
		t.Errorf("同一页面换令牌再来不该再放行: %v", again)
	}
}

// pointsFromURL 是 resp.URL 登记注入点的入口: 同一路径换个令牌再来, 不该再产出新点;
// 登记进去的是先到的那个带令牌的地址, 原样。
func TestPointsFromURLRegistersFirstTokenVariantOnly(t *testing.T) {
	c := c2NewCrawler(t, "https://a.example.com/")
	c.pointsFromURL("https://a.example.com/login;jsessionid=AAAA1111?next=1")
	before := c.Points()
	if len(before) == 0 {
		t.Fatal("第一次应当产出注入点")
	}
	for _, tok := range []string{"BBBB2222", "CCCC3333", "DDDD4444"} {
		c.pointsFromURL("https://a.example.com/login;jsessionid=" + tok + "?next=1")
	}
	after := c.Points()
	if len(after) != len(before) {
		t.Errorf("换令牌不该产出新注入点: %d -> %d", len(before), len(after))
	}
	for _, p := range after {
		if !strings.Contains(p.Base.URL, "jsessionid=AAAA1111") {
			t.Errorf("登记的应当是先到的那个带令牌的地址: %s", p.Base.URL)
		}
	}
}

// 服务端把每个页面都跳到 /login;jsessionid=<新令牌> (Tomcat 对无 Cookie 客户端的做法):
// 落点上的路径注入点只登记一次, 不是每个页面一个。
//
// 数的是"登记了几个注入点、每个位置几次", 而不是"基准地址有几个": /login 有两个注入位置 (末尾追加、
// 第 0 段), pathPointsFor 对它们逐个占位 (takePathShape 各自加锁), 两个位置之间没有把整条地址锁成一个
// 原子动作。抓取是并发的, 两个落点 (令牌不同) 交错时, 一个抢到"末尾追加"、另一个抢到"第 0 段" ——
// 每个位置仍然只登记一次, 覆盖不变, 只是两个点各自挂着哪一个落点的令牌取决于调度。
// 原来断言"基准地址只有一个"把这种无害的交错也判成失败, 压力下每几百次跑就出现一次 (改动之前的
// 版本同样), 是测试写得比产品保证的更严, 见 TestLandingPointsFromFreshTokensNeverDuplicate。
func TestRedirectLandingWithFreshTokenRegistersOnce(t *testing.T) {
	const n = 12
	var ctr atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 1; i <= n; i++ {
				fmt.Fprintf(&b, `<a href="/area%d/home">a%d</a>`, i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(r.URL.Path, "/area"):
			http.Redirect(w, r, fmt.Sprintf("/login;jsessionid=%X", ctr.Add(1)*7919), http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<html><body>login</body></html>")
		}
	}))
	defer srv.Close()

	c := c2Crawl(t, []string{srv.URL + "/"}, nil)

	// 一个落点地址能产出几个路径注入点, 就是"只登记一次"该有的总数 (不管来自哪个落点)。
	perLanding := model.PathPoints(newRequest(http.MethodGet, srv.URL+"/login;jsessionid=1F0"))
	perName := map[string]int{}
	total := 0
	for _, p := range c.Points() {
		if p.Location == model.LocPath && strings.Contains(p.Base.URL, "/login") {
			perName[p.Name]++
			total++
			if !strings.Contains(p.Base.URL, ";jsessionid=") {
				t.Errorf("登记的应当是服务端原样给的带令牌落点: %s", p.Base.URL)
			}
		}
	}
	if total != len(perLanding) {
		t.Errorf("/login 落点上的路径注入点应当共 %d 个 (每个位置一次), 实际 %d 个: %v", len(perLanding), total, perName)
	}
	for name, n := range perName {
		if n != 1 {
			t.Errorf("落点上的路径注入点 %s 应当只登记 1 次, 实际 %d 次", name, n)
		}
	}
}

// 落点令牌每页一换时, 路径注入点不重复登记: 按登记的个数守 (每个位置至多一个), 不按基准地址守。
//
// 分两半:
//   - 顺序到达 (一个落点接一个落点): 结果是确定的, 先到的落点包办全部位置, 基准地址只有一个。
//   - 并发到达: 各个位置各自占位, 落点交错时基准地址可以是两个 (见上一条测试的说明), 但每个位置
//     仍然只登记一次 —— 重复登记才是坏的 (改动之前令牌进了去重键, 十几个落点会登记出十几份)。
//
// 并发这一半是为了把"基准地址可以不止一个"这件事本身钉住: 它不是缺陷, 也不该被谁悄悄"修"成要求单一落点
// (那样要把 pathPointsFor 的整个占位过程放进一把锁, 换来的只是同一批点挂同一个令牌, 覆盖不变)。
func TestLandingPointsFromFreshTokensNeverDuplicate(t *testing.T) {
	const landings = 16
	token := func(i int) string { return fmt.Sprintf("https://a.example.com/login;jsessionid=%04X", (i+1)*7919) }
	want := len(model.PathPoints(newRequest(http.MethodGet, token(0))))
	if want < 2 {
		t.Fatalf("测试前提不成立: /login 应当至少有两个路径注入位置, 实际 %d", want)
	}
	landingPoints := func(c *Crawler) (perName map[string]int, bases map[string]bool, total int) {
		perName, bases = map[string]int{}, map[string]bool{}
		for _, p := range c.Points() {
			if p.Location == model.LocPath && strings.Contains(p.Base.URL, "/login") {
				perName[p.Name]++
				bases[p.Base.URL] = true
				total++
			}
		}
		return
	}

	t.Run("sequential", func(t *testing.T) {
		c := c2NewCrawler(t, "https://a.example.com/")
		for i := 0; i < landings; i++ {
			c.pointsFromURL(token(i))
		}
		perName, bases, total := landingPoints(c)
		if total != want {
			t.Errorf("顺序到达 %d 个落点: 路径注入点应共 %d 个, 实际 %d 个: %v", landings, want, total, perName)
		}
		if len(bases) != 1 || !bases[token(0)] {
			t.Errorf("顺序到达时先到的落点包办全部位置, 基准地址应只有 %s, 实际 %v", token(0), bases)
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		const rounds = 200
		split := 0
		for r := 0; r < rounds; r++ {
			c := c2NewCrawler(t, "https://a.example.com/")
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := 0; i < landings; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					c.pointsFromURL(token(i))
				}(i)
			}
			close(start)
			wg.Wait()
			perName, bases, total := landingPoints(c)
			if total != want {
				t.Fatalf("第 %d 轮: 并发到达 %d 个落点, 路径注入点应共 %d 个, 实际 %d 个: %v", r, landings, want, total, perName)
			}
			for name, n := range perName {
				if n != 1 {
					t.Fatalf("第 %d 轮: 路径注入点 %s 应只登记 1 次, 实际 %d 次", r, name, n)
				}
			}
			if len(bases) > 1 {
				split++
			}
		}
		t.Logf("并发到达: %d 轮里有 %d 轮两个位置挂在不同落点上 (无害, 各位置仍只登记一次)", rounds, split)
	})
}

// normalizeURL 一个字节都不改令牌: 抓取、登记用的地址是服务端原样给的。
// 令牌只在 normalizePassive (归档地址, 令牌早已失效) 里剥掉。
func TestNormalizeURLKeepsSessionTokensVerbatim(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://a.com/list;jsessionid=AAA?q=1", "https://a.com/list;jsessionid=AAA?q=1"},
		{"https://a.com/(S(abc123))/list.aspx#top", "https://a.com/(S(abc123))/list.aspx"},
		{"https://a.com:443/x;jsessionid=A", "https://a.com/x;jsessionid=A"},
		{"https://a.com/a;PHPSESSID=abc/b", "https://a.com/a;PHPSESSID=abc/b"},
	} {
		if got := normalizeURL(tc.in); got != tc.want {
			t.Errorf("normalizeURL(%q) = %q, 期望原样保留令牌 %q", tc.in, got, tc.want)
		}
	}
	// 归档里的令牌是过期的, 留着只会让同一页面按会话 ID 裂成几十份: 这里照旧剥掉
	for _, tc := range []struct{ in, want string }{
		{"http://a.com/list;jsessionid=AAA?q=1", "https://a.com/list?q=1"},
		{"http://a.com:80/(S(abc123))/list.aspx", "https://a.com/list.aspx"},
		{"//a.com/x;PHPSESSID=abc", "https://a.com/x"},
	} {
		if got := normalizePassive(tc.in); got != tc.want {
			t.Errorf("normalizePassive(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
}
