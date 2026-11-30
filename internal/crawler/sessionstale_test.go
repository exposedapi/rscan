package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 陈旧的会话令牌先到并失败, 不能让判重名额白白烧掉。
//
// 喂入的种子 (--url-file、归档) 里常带着早已过期的 ;jsessionid=: 那条先被抓、被服务端 403 回来。
// 之后从正确会话里链出来的有效令牌那一条如果因为"同一个页面已经见过"被挡下,
// 私有区域整块就抓不到了 —— 比改动之前更少 (改动之前每种写法各抓一遍)。
func TestStaleSessionSeedDoesNotShadowTheValidLink(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=VALID">list</a></body></html>`)
		case strings.HasPrefix(p, "/app/list"):
			if !strings.Contains(p, "jsessionid=VALID") {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "session expired")
				return
			}
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=DEAD"}
	})

	got := strings.Join(hl.all(), " ")
	if !strings.Contains(got, "/app/list;jsessionid=DEAD") {
		t.Fatalf("测试前提不成立: 陈旧令牌的种子应当先被抓: %v", hl.all())
	}
	if !strings.Contains(got, "/app/list;jsessionid=VALID") {
		t.Fatalf("有效令牌的链接被陈旧令牌的那一条挡下了: %v", hl.all())
	}
	if !strings.Contains(got, "/app/private;jsessionid=VALID") {
		t.Errorf("私有区域应当抓得到: %v", hl.all())
	}
	// 失败的写法只抓一次, 不会被反复重取
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "jsessionid=DEAD") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("失效的那条链接只该抓 1 次, 实际 %d 次", n)
	}
	_ = cw
}

// 对照: 成功的地址照旧占着名额 —— 每条链接都换新令牌的站点仍然只抓一遍 (放大被挡住)。
func TestSuccessfulTokenVariantsStillDedupe(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&b, `<a href="/s%c;jsessionid=T%d%d">x</a>`, 'a'+i, len(hl.all()), i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	if got := len(hl.all()); got > 30 {
		t.Errorf("每条链接换新令牌的站点应当被去重挡住, 却发了 %d 个请求", got)
	}
}

// 传输错误 (连接被掐断) 也要释放名额, 不只是状态码 >= 400 才释放。
//
// 陈旧令牌的那一条如果落在一个会掐连接的后端上, 出错路径不释放的话, 名额白白烧掉,
// 之后从有效会话里链出来的那一条 (这里是下一层才出现的) 就被挡在外面。
// 这里没有同一批里的备用: 有效写法要到下一层才出现, 只有释放名额它才进得来。
func TestTransportErrorReleasesTheSessionKey(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=DEAD">d</a><a href="/hub">hub</a></body></html>`)
		case p == "/hub":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=VALID">v</a></body></html>`)
		case strings.Contains(p, "jsessionid=DEAD"):
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close() // 不回任何响应: 客户端拿到的是传输错误, 不是状态码
			}
		case strings.HasPrefix(p, "/app/list"):
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
		cfg.Retries = 0
	})
	if !hl.has("/app/list;jsessionid=DEAD") {
		t.Fatalf("测试前提不成立: 陈旧写法应当先被抓: %v", hl.all())
	}
	if !hl.has("/app/list;jsessionid=VALID") || !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("传输错误之后名额没有释放, 后一层里的有效写法被挡下了: %v", hl.all())
	}
}

// 失败过的写法被页面再次链到时不重抓 (deadVariant 在 collect 里参与判重)。
//
// 名额是失败时释放的, 光靠 seenURL 挡不住同一条失效链接: 站点每个页面页脚都挂着一条
// 过期的 ;jsessionid= 链接的话, 每一层都会把它当成"新名额"再抓一遍。改动之前同一个地址只抓一次。
// (原来的测试里失效的地址只出现在种子里、没有被页面再次链到, 这一支判重没被碰到过。)
func TestRelinkedDeadVariantIsNotRefetched(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			// 页面里再次链到那条失效的写法, 同时给出有效写法
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=DEAD">d</a><a href="/app/list;jsessionid=VALID">v</a></body></html>`)
		case strings.Contains(p, "jsessionid=DEAD"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `<html><head><title>Not Found</title></head><body>expired</body></html>`)
		case strings.HasPrefix(p, "/app/list"):
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)

	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=DEAD"}
	})
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "jsessionid=DEAD") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("失效的写法被页面再次链到, 也只该抓 1 次, 实际 %d 次: %v", n, hl.all())
	}
	if !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("有效写法应当照常抓到私有区域: %v", hl.all())
	}
}

// deadVariant 有硬上限 (maxDeadVariants): 满了之后不再记、也不再释放名额, 退回先到先得。
//
// 整站的会话令牌都是坏的时, 每个失败的地址都往里记一条; 不设上限它就随失败数无界增长。
// 第 maxDeadVariants+1 个失败者照旧占着名额 (行为和改动之前一样), 只是不再被记下来。
func TestDeadVariantRecordIsCapped(t *testing.T) {
	c := rcBare(t)
	var last string
	for i := 0; i <= maxDeadVariants; i++ { // 比上限多一个
		last = fmt.Sprintf("http://a.example.com/p%d;jsessionid=T%d", i, i)
		c.seenURL[sessionKey(last)] = true // 相当于 collect 已经放行了它
		c.releaseSessionKey(last)
	}
	if got := len(c.deadVariant); got != maxDeadVariants {
		t.Errorf("deadVariant 记了 %d 条, 上限 %d", got, maxDeadVariants)
	}
	if c.deadVariant[last] {
		t.Error("超出上限的失败写法不该再被记下")
	}
	if !c.seenURL[sessionKey(last)] {
		t.Error("超出上限之后不再释放名额: 第 maxDeadVariants+1 个失败者应当仍占着 (先到先得)")
	}
	// 上限之内的照旧释放
	if c.seenURL[sessionKey("http://a.example.com/p0;jsessionid=T0")] {
		t.Error("上限之内的失败写法应当已经释放名额")
	}
}
