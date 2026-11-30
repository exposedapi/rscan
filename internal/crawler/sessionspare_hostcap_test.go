package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 这一组测试守的是备用写法 (variantSlot) 和"单个主机页数上限" (MaxPagesPerHost) 的关系, 以及
// 备用抓取前的两道前置闸 (上下文已取消、页数上限已满) 里的前一道。
//
// 背景: 备用是 fetchOne 里在 collect 的闸门之外直接抓的 —— 它顶替占位者, 占位者的名额已经记过账。
// 但"名额记过账"只是页数 (c.pages) 那一层、加上 collect 里给占位者记的一份单主机页数; 备用自己
// 是又多出来的一次抓取, 不记账的话, 一个"带令牌的页面都失败"的主机每个键会抓两次, 抓到的页数
// 是单主机上限的两倍。改动之前每种写法各抓一遍、各占一份单主机名额, 所以上限是守得住的:
// 备用不能把这条上限放松。

// capSite 起一个"根页面把 pages 个页面各用两个令牌写法 (;jsessionid=A<i>、;jsessionid=B<i>) 链出来,
// 而所有 /pg* 都是 404"的站点。第二个写法就是第一个失败之后的备用。
func capSite(t *testing.T, pages int) (*httptest.Server, *rcHits) {
	t.Helper()
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		// 每个请求一条新连接: 请求数才是准的 (见 spareSite)。
		w.Header().Set("Connection", "close")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < pages; i++ {
				fmt.Fprintf(&b, `<a href="/pg%d;jsessionid=A%d">a</a><a href="/pg%d;jsessionid=B%d">b</a>`, i, i, i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
	}))
	t.Cleanup(srv.Close)
	return srv, hl
}

// 证明夹具 (验证方的 Adv8_HostCap): 一个主机上 20 个页面各带两个令牌写法, 全部 404, 单主机上限 5。
//
// 改动之前: 每个写法各占一份名额, 到 5 就停, 服务端见到 5 个 /pg 请求。
// 只放行先到者、不带备用时同样是 5。带了备用而备用不记账时是 10 (5 个占位者 + 5 个备用) ——
// 单主机上限被突破了一倍, 通配符扫描里一个主机就能吃掉别的主机的额度。
//
// 备用要记进单主机页数, 名额用完就不再抓; 3 个页面 (6 个写法) 上限 5 的一行专门钉"记账"这件事:
// 只查不记的话, 3 个占位者之后 3 个备用都放得进去, 总数是 6 而不是 5。
func TestSpareIsChargedToHostPageCap(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pages   int
		cap     int
		want    int // 服务端见到的 /pg 请求数
		dropped int // 汇总里 "因单主机上限没抓" 的地址数 (被挡下的占位者 + 被挡下的备用)
	}{
		{"20页-上限5", 20, 5, 5, 20},  // 占位者就把名额用完了 (15 个占位者被挡), 5 个备用也一个都轮不到
		{"3页-上限5", 3, 5, 5, 1},     // 3 个占位者 + 只够 2 个备用: 记了账才是 5, 只查不记是 6
		{"3页-上限6", 3, 6, 6, 0},     // 名额刚好够 3 + 3: 备用照抓, 上限不是"备用一律不抓"
		{"3页-上限100", 3, 100, 6, 0}, // 对照: 名额宽裕时每个失败的页面都补一次备用
		{"3页-不设上限", 3, 0, 6, 0},    // 对照: 不设上限 (默认) 时行为和以前一样
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, hl := capSite(t, tc.pages)
			c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = tc.cap })
			got := len(hl.pathsWithPrefix("/pg"))
			if got != tc.want {
				t.Errorf("单主机上限 %d, %d 个页面各两个令牌写法、全部 404: 服务端应见到 %d 个 /pg 请求, 实际 %d 个: %v",
					tc.cap, tc.pages, tc.want, got, hl.pathsWithPrefix("/pg"))
			}
			if tc.cap > 0 {
				if pages := c.hostPages[hostOfURL(srv.URL)]; pages > tc.cap {
					t.Errorf("单主机页数记账 %d 超过上限 %d", pages, tc.cap)
				}
			}
			// 少抓的要说出来: 没抓的备用也算被上限挡下的地址, 不然 "占位者刚好抓完、只剩备用被挡" 的主机
			// 在汇总里看不出撞过上限。
			if dropped, _ := c.HostCapped(); dropped != tc.dropped {
				t.Errorf("单主机上限 %d: 汇总里被上限挡下的地址应为 %d, 实际 %d", tc.cap, tc.dropped, dropped)
			}
		})
	}
}

// 边界: 占位者已经把名额记到"上限 - 1"时, 备用正好用掉最后一个; 记到上限时备用不抓。
// 钉的是比较符 (>= 还是 >): 写成 > 会在上限用完之后还放一个备用过去。
func TestSpareHostCapBoundary(t *testing.T) {
	const valid = "/app/list;jsessionid=VALID"
	links := []string{"/app/list;jsessionid=DEAD", valid}

	// 上限 1: 占位者 (DEAD) 占满, 备用 (VALID) 不抓。
	srv, hl := spareSite(t, links, "403")
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 1 })
	if hl.has(valid) {
		t.Errorf("单主机上限 1 已被占位者用完, 备用不该被抓: %v", hl.all())
	}

	// 上限 2: 占位者一个、备用一个, 刚好放行 (备用抓得到, 它链出去的私有页已经没有名额了)。
	srv, hl = spareSite(t, links, "403")
	c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 2 })
	if !hl.has(valid) {
		t.Errorf("单主机上限 2 还剩一个名额, 备用应当被抓: %v", hl.all())
	}
	if hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("备用已经用掉最后一个名额, 它链出去的私有页不该再抓: %v", hl.all())
	}
	if got := c.hostPages[hostOfURL(srv.URL)]; got != 2 {
		t.Errorf("占位者 + 备用共记 2 份单主机页数, 实际 %d", got)
	}
}

// 对照: 名额宽裕的主机上, 备用把被先到者挡下的有效写法补回来 (私有区域抓得到), 而且账记得对:
// 占位者 1 + 备用 1 + 备用链出去的私有页 1 (collect 里记的) = 3。
// 这是上面几条不能"因噎废食"的证据 —— 备用改成一律不抓也能让上限守住, 但会把私有区域再丢掉。
func TestSpareStillReachesPrivateAreaUnderAHostCap(t *testing.T) {
	srv, hl := spareSite(t, []string{"/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"}, "403")
	c := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) { c.MaxPagesPerHost = 50 })
	if !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("名额宽裕时备用应当顶上, 私有区域应当抓得到: %v", hl.all())
	}
	if got := c.hostPages[hostOfURL(srv.URL)]; got != 3 {
		t.Errorf("单主机页数应记 3 (占位者、备用、私有页), 实际 %d", got)
	}
}

// 备用抓取前的第一道闸: 上下文已经取消就不抓。
//
// 占位者的响应回来时抓取已经被叫停 (使用者中断、总时限到了), 再为备用发一次请求只会白白多花一次
// 尝试 (httpx 里 spend 先记账、再发现上下文已取消)。服务端看不出区别 —— 取消了的上下文根本发不出
// 请求 —— 所以数的是客户端的请求账 (Sent) 和爬虫的日志 (抓取失败会打一行)。
func TestSpareNotAttemptedOnceContextIsCancelled(t *testing.T) {
	const dead, valid = "/app/list;jsessionid=DEAD", "/app/list;jsessionid=VALID"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var cr atomic.Pointer[Crawler] // 处理器在爬虫造好之前不会被调用, 但用原子指针省得去论证这一点
	var sentAtCancel atomic.Int64
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close")
		switch {
		case r.URL.Path == "/":
			fmt.Fprintf(w, `<html><body><a href="%s">a</a><a href="%s">b</a></body></html>`, dead, valid)
		case strings.HasPrefix(r.URL.RequestURI(), dead):
			// 占位者失败的同时叫停抓取: 响应回到爬虫时上下文已经是取消状态。
			sentAtCancel.Store(cr.Load().cli.Sent())
			cancel()
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "<html><head><title>Not Found</title></head><body>gone</body></html>")
		default:
			fmt.Fprint(w, "<html><body>ok</body></html>")
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	var logs atomic.Value
	logs.Store("")
	c := New(cfg, httpx.New(cfg))
	cr.Store(c)
	c.Log = func(format string, args ...any) {
		logs.Store(logs.Load().(string) + fmt.Sprintf(format, args...) + "\n")
	}
	runCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	_ = c.Run(runCtx) // 中途被取消, 返回上下文错误是预期的

	if sentAtCancel.Load() == 0 {
		t.Fatalf("占位者根本没被抓到, 测试没有走到要测的地方: %v", hl.all())
	}
	if hl.has(valid) {
		t.Errorf("上下文取消之后备用不该被抓: %v", hl.all())
	}
	if got := c.cli.Sent(); got != sentAtCancel.Load() {
		t.Errorf("上下文取消之后不该再有任何请求尝试: 取消时已发 %d 次, 结束时 %d 次", sentAtCancel.Load(), got)
	}
	if s := logs.Load().(string); strings.Contains(s, "jsessionid=VALID") {
		t.Errorf("上下文取消之后备用不该被尝试 (日志里出现了它): %s", s)
	}
}
