package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 这一组测试守的是"同一个页面的令牌变体放在同一批里, 备用写法补回被先到者挡下的那一个"。
//
// 背景: 抓取判重按 sessionKey (令牌取值不进键), 令牌每条链接一换的站点因此不再成倍放大请求。
// 代价是同一批里同一个页面带着两个不同令牌出现时, 只放行先到的那个。先到的若恰好是陈旧令牌,
// 抓下来是 403, 后到的有效令牌那条已经被挡在外面 —— 私有区域整块丢了。改动之前每种写法各抓一遍,
// 这里是比改动之前更少的地方。释放名额 (releaseSessionKey) 只在有效那条到得更晚 (下一批、下一层)
// 时才有用。
//
// 备用 (variantSlot): 每个键至多留一个, 占位者抓取失败才抓, 占位者成功就不抓 ——
// 所以每条链接一换令牌、页面又都正常的站点请求数不变, 页面都失败的站点每个键每层至多多抓一次。

// spareSite 起一个"根页面链到 /app/list 的若干令牌写法"的站点。
//
//	/                    链到 rootLinks 给的各个写法
//	/app/list;...=VALID  有效, 链到 /app/private;jsessionid=VALID?x=1
//	/app/list;...=其他   陈旧, 按 dead 给的方式失败
//	其余                 普通页面
//
// dead 取 "403" (无标题短页, 会被当成防护拦截)、"404"、"500" 或 "reset" (服务端直接掐断连接, 传输错误)。
func spareSite(t *testing.T, rootLinks []string, dead string) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		p := r.URL.Path
		w.Header().Set("Content-Type", "text/html")
		// 每个请求一条新连接: 否则 net/http 会在被复用的连接被掐断时自己悄悄重发一次, 请求数就不准了。
		w.Header().Set("Connection", "close")
		switch {
		case p == "/":
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, l := range rootLinks {
				fmt.Fprintf(&b, `<a href="%s">x</a>`, l)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
		case strings.HasPrefix(p, "/app/list"):
			if strings.Contains(p, "jsessionid=VALID") {
				fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
				return
			}
			switch dead {
			case "reset":
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
			case "403":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "session expired")
			case "500":
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "<html><head><title>Server Error</title></head><body>boom</body></html>")
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
			}
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// count 数出请求里带 sub 的有几个。
func spareCount(hl *rcHits, sub string) int {
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, sub) {
			n++
		}
	}
	return n
}

// 证明夹具 (验证方给出的 zzb_sess): 同一批里陈旧令牌先、有效令牌后。
//
// 改动之前两个写法都抓, 到得了 /app/private; 只放行先到者时只抓陈旧的那个, 私有区域丢失。
// 有效令牌在前时三方都到得了 —— 那一半当对照。
func TestSameBatchStaleTokenFirstStillReachesPrivateArea(t *testing.T) {
	const dead = "/app/list;jsessionid=DEAD"
	const valid = "/app/list;jsessionid=VALID"

	t.Run("stale-first", func(t *testing.T) {
		srv, hl := spareSite(t, []string{dead, valid}, "403")
		rcCrawl(t, []string{srv.URL + "/"}, nil)
		if !hl.has(valid) {
			t.Fatalf("有效令牌的写法被同一批里先到的陈旧写法挡下了: %v", hl.all())
		}
		if !hl.has("/app/private;jsessionid=VALID?x=1") {
			t.Errorf("私有区域应当抓得到: %v", hl.all())
		}
		if n := spareCount(hl, "jsessionid=DEAD"); n != 1 {
			t.Errorf("陈旧的那条只该抓 1 次, 实际 %d 次", n)
		}
		if n := spareCount(hl, "jsessionid=VALID"); n != 2 { // 列表页一次、私有页一次
			t.Errorf("有效令牌的请求应为 2 个 (列表页、私有页), 实际 %d 个: %v", n, hl.all())
		}
	})

	t.Run("valid-first", func(t *testing.T) {
		srv, hl := spareSite(t, []string{valid, dead}, "403")
		rcCrawl(t, []string{srv.URL + "/"}, nil)
		if !hl.has("/app/private;jsessionid=VALID?x=1") {
			t.Errorf("私有区域应当抓得到: %v", hl.all())
		}
		// 先到的有效写法成功了: 备用不该被抓 (令牌每条链接一换的站点靠这个不放大)
		if n := spareCount(hl, "jsessionid=DEAD"); n != 0 {
			t.Errorf("占位者成功之后备用不该被抓, 实际抓了 %d 次: %v", n, hl.all())
		}
	})
}

// 占位者失败的四种方式, 备用都要顶上: 防护拦截 (403 无标题短页)、404、500、传输错误 (连接被掐断)。
//
// 传输错误那一支同时守着 releaseSessionKey 在出错路径上的调用: 出错路径不调它, 备用就永远轮不到。
func TestSpareTakesOverWhenFirstVariantFails(t *testing.T) {
	for _, dead := range []string{"403", "404", "500", "reset"} {
		t.Run(dead, func(t *testing.T) {
			srv, hl := spareSite(t, []string{
				"/app/list;jsessionid=DEAD",
				"/app/list;jsessionid=VALID",
			}, dead)
			rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
				cfg.Retries = 0 // 传输错误不重试, 请求数才好数
			})
			if !hl.has("/app/private;jsessionid=VALID?x=1") {
				t.Errorf("%s: 备用没有顶上, 私有区域丢了: %v", dead, hl.all())
			}
			if n := spareCount(hl, "jsessionid=DEAD"); n != 1 {
				t.Errorf("%s: 失败的写法只该抓 1 次, 实际 %d 次", dead, n)
			}
		})
	}
}

// 对照: 两个写法都正常时只抓先到的那个 —— 备用不能变成"每个变体都抓一遍"。
// 这是改动之前 (每个写法各抓一遍) 和现在的分界线; 令牌每条链接一换的正常站点全靠它不放大。
func TestSpareNotFetchedWhenFirstVariantSucceeds(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body><a href="/p;jsessionid=AAAA">a</a><a href="/p;jsessionid=BBBB">b</a><a href="/p;jsessionid=CCCC">c</a></body></html>`)
			return
		}
		fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	var got []string
	for _, h := range hl.all() {
		if strings.HasPrefix(h, "/p") {
			got = append(got, h)
		}
	}
	if len(got) != 1 || got[0] != "/p;jsessionid=AAAA" {
		t.Errorf("三个令牌写法都正常, 只该抓先到的那个, 实际 %v", got)
	}
}

// 备用至多一个, 顶上之后再失败也不再往下找: 同一批里三个写法 (陈旧、陈旧、有效) 时抓前两个,
// 第三个不抓。这是上界, 不是愿望 —— 每个键每层至多多抓一次, 才谈得上"不把放大放回来"。
func TestSpareGivesUpAfterOneAttempt(t *testing.T) {
	srv, hl := spareSite(t, []string{
		"/app/list;jsessionid=DEAD1",
		"/app/list;jsessionid=DEAD2",
		"/app/list;jsessionid=VALID",
	}, "404")
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	if n := spareCount(hl, "/app/list"); n != 2 {
		t.Errorf("同一批里三个写法, 该抓 2 个 (占位者 + 一个备用), 实际 %d 个: %v", n, hl.all())
	}
}

// 令牌每条链接都换、页面又全是错误页的站点 (验证方的 fresh404 / fresh403): 请求数必须有界。
//
// 改动之前每个新令牌都是新页面, 每层成倍放大 (这里深度 6 时上千个请求)。名额随失败释放之后
// 每个键每层只抓一个; 备用最多再多抓一个 —— 每个键每层至多 2 次, 上界是 1 + 2 x 键数 x 深度。
// 页面都正常的对照站点则一个都不多抓: 根页 + 每个键一次。
func TestFreshTokenFailingPagesStayBounded(t *testing.T) {
	const keys = 8 // 每个页面链到 /sec/1../sec/6、/find、/about
	run := func(t *testing.T, status, depth int) int {
		var seq atomic.Int64
		hl := &rcHits{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hl.add(r.URL.RequestURI())
			fresh := func(p string) string { return fmt.Sprintf("%s;jsessionid=T%06d", p, seq.Add(1)) }
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 1; i <= 6; i++ {
				fmt.Fprintf(&b, `<a href="%s">s</a>`, fresh(fmt.Sprintf("/sec/%d", i)))
			}
			fmt.Fprintf(&b, `<a href="%s?q=x">f</a><a href="%s">a</a></body></html>`, fresh("/find"), fresh("/about"))
			w.Header().Set("Content-Type", "text/html")
			if status != http.StatusOK && strings.HasPrefix(r.URL.Path, "/sec/") {
				w.WriteHeader(status)
			}
			fmt.Fprint(w, b.String())
		}))
		t.Cleanup(srv.Close)
		rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
			cfg.MaxDepth = depth
			cfg.MaxPages = 2000
		})
		n := 0
		for _, h := range hl.all() {
			if h != "/robots.txt" && !strings.HasPrefix(h, "/sitemap") {
				n++
			}
		}
		return n
	}
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		for _, depth := range []int{3, 6} {
			t.Run(fmt.Sprintf("%d-depth%d", status, depth), func(t *testing.T) {
				got, max := run(t, status, depth), 1+2*keys*depth
				if got > max {
					t.Errorf("状态 %d 深度 %d: 服务端见到 %d 个请求, 上界 %d (每个键每层至多 2 次)", status, depth, got, max)
				}
				t.Logf("状态 %d 深度 %d: %d 个请求 (上界 %d)", status, depth, got, max)
			})
		}
	}
	t.Run("healthy-control", func(t *testing.T) {
		// 页面都正常: 根页 + 每个键一次, 之后的层里所有键都已被占住, 一个新请求都没有。
		if got, want := run(t, http.StatusOK, 6), 1+keys; got != want {
			t.Errorf("页面都正常的站点应恰好抓 %d 个 (根页 + 每个键一次), 实际 %d 个", want, got)
		}
	})
}

// 顶上的备用要受页数上限管: 占位者和备用都是页面, 上限用完了就不再抓。
// (备用不走 collect 的闸门, 所以这一道得在顶上的那一刻自己看。)
func TestSpareRespectsThePageCap(t *testing.T) {
	links := []string{"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"}

	// 根页 + 陈旧页 (404 也算一个页面) 已经占满两个页数, 备用不该再抓。
	srv, hl := spareSite(t, links, "404")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { cfg.MaxPages = 2 })
	if hl.has("/app/list;jsessionid=VALID") {
		t.Errorf("页数上限用完之后备用不该被抓: %v", hl.all())
	}

	// 对照: 多留一个名额, 备用就抓得到 (证明上面不是备用整体坏了)。
	srv, hl = spareSite(t, links, "404")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { cfg.MaxPages = 3 })
	if !hl.has("/app/list;jsessionid=VALID") {
		t.Errorf("页数上限还有余量时备用应当被抓: %v", hl.all())
	}
}

// 起始地址和喂入的种子走 Run 里那条判重: 同一页面的两个令牌写法 (陈旧的先、有效的后) 也要有备用。
// 改动之前两个都抓。
func TestSeedTokenVariantsGetASpare(t *testing.T) {
	srv, hl := spareSite(t, nil, "403")
	rcCrawl(t, []string{srv.URL + "/app/list;jsessionid=DEAD"}, func(cfg *config.Config, c *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=VALID"}
	})
	if !hl.has("/app/list;jsessionid=VALID") || !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("种子里的有效写法被同一批里先到的陈旧写法挡下了: %v", hl.all())
	}
}
