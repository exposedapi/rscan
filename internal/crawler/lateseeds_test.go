package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 后到的被动种子 (历史归档回来得比抓取慢) 的处理。
//
// 原来有两个缺口:
//   - 主循环只在队列空了时才等种子。层数先用完的站点上, 归档晚到的地址没人取 ——
//     引擎只是在 Run 返回之后等归档结束, 那时 AddSeeds 喂进去的东西谁也不会再读;
//   - 队列空了之后等来的种子接着已用的深度往下抓, 而注释写的是"和起始目标平级、不占深度",
//     于是一个只有两层的站点后面接的种子只能抓两层。

// rcChainSite 起一条链站点: 首页 -> a1 -> ... -> a<maxA> (maxA=0 表示首页没有出链);
// /seed -> s1 -> s2 -> ... (无穷链, 深度多少层就抓多少层, 用来量"种子拿到了几层深度")。
// /late/<n> 是叶子页, 用来量"抓了几个种子"。
func rcChainSite(t *testing.T, maxA int, hl *rcHits) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		num := func(prefix string) (int, bool) {
			if !strings.HasPrefix(p, prefix) {
				return 0, false
			}
			n, err := strconv.Atoi(strings.TrimPrefix(p, prefix))
			return n, err == nil
		}
		switch {
		case p == "/":
			if maxA >= 1 {
				fmt.Fprint(w, `<html><body>home <a href="/a1">a1</a></body></html>`)
			} else {
				fmt.Fprint(w, `<html><body>home</body></html>`)
			}
		case p == "/seed":
			fmt.Fprint(w, `<html><body>seed <a href="/s1">s1</a></body></html>`)
		default:
			if n, ok := num("/a"); ok {
				if n < maxA {
					fmt.Fprintf(w, `<html><body>a%d <a href="/a%d">next</a></body></html>`, n, n+1)
				} else {
					fmt.Fprintf(w, `<html><body>a%d end</body></html>`, n)
				}
				return
			}
			if n, ok := num("/s"); ok {
				fmt.Fprintf(w, `<html><body>s%d <a href="/s%d">next</a></body></html>`, n, n+1)
				return
			}
			if strings.HasPrefix(p, "/late/") {
				fmt.Fprint(w, `<html><body>late leaf</body></html>`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// rcSeedChain 从请求日志里挑出种子链上被抓过的页面, 按路径排好序返回。
func rcSeedChain(hl *rcHits) []string {
	var got []string
	for _, h := range hl.all() {
		if h == "/seed" {
			got = append(got, h)
			continue
		}
		if strings.HasPrefix(h, "/s") {
			if _, err := strconv.Atoi(strings.TrimPrefix(h, "/s")); err == nil {
				got = append(got, h)
			}
		}
	}
	return got
}

// rcLateSeedsAfter 等站点收到 waitFor 这个请求之后, 再过 settle, 才把种子送进去并关上种子门。
// 返回的通道在 AddSeeds 之后关闭。
//
// 不按"从开始算起多少毫秒"来定时: 机器忙的时候抓取会慢, 定时的种子就可能落在抓取途中
// (那是"早到", 不是这里要测的"后到")。跟着站点自己的请求走, 与机器快慢无关。
func rcLateSeedsAfter(cw *Crawler, hl *rcHits, waitFor string, settle time.Duration, seeds []string) <-chan struct{} {
	gate := make(chan struct{})
	added := make(chan struct{})
	cw.SetSeedGate(gate)
	go func() {
		defer close(added)
		defer close(gate)
		for deadline := time.Now().Add(20 * time.Second); !hl.has(waitFor) && time.Now().Before(deadline); {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(settle)
		cw.AddSeeds(seeds)
	}()
	return added
}

func rcLateURLs(origin string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s/late/%d", origin, i)
	}
	return out
}

// 后到的种子链要拿到完整的深度, 不管抓取是怎么结束的。
//
// 四种情形 (MaxDepth=3, 即第 0~3 层共四层):
//
//	起始就给了种子       —— 没有"后到"这回事, 行为不变, 四层
//	站点第 2 层就空了    —— 原来只抓 /seed、/s1 两层 (接着已用的深度)
//	站点第 1 层就空了    —— 原来只抓三层
//	站点五层深, 层数用完 —— 原来一层都没抓 (种子躺在队列里没人取)
func TestLateSeedChainGetsFullDepth(t *testing.T) {
	full := []string{"/seed", "/s1", "/s2", "/s3"}
	cases := []struct {
		name  string
		maxA  int
		late  bool
		last  string   // 主抓取会请求的最后一个页面: 等它出现之后种子才到
		chain []string // 期望抓到的种子链
	}{
		{"起始就给种子", 1, false, "", full},
		{"站点第2层空了后到", 1, true, "/a1", full},
		{"站点第1层空了后到", 0, true, "/", full},
		{"站点五层深后到", 5, true, "/a3", full},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcChainSite(t, tc.maxA, hl)
			var added <-chan struct{}
			cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
				if !tc.late {
					cfg.SeedURLs = []string{srv.URL + "/seed"}
					return
				}
				added = rcLateSeedsAfter(cc, hl, tc.last, 300*time.Millisecond, []string{srv.URL + "/seed"})
			})
			if tc.late {
				<-added
			}
			if got := rcSeedChain(hl); !rcSameStrings(got, tc.chain) {
				t.Errorf("种子链应当抓到 %v, 实际 %v", tc.chain, got)
			}
			if cw.hasPendingSeeds() {
				t.Error("种子还躺在队列里没人取")
			}
			// 深度上限仍然管着后到的种子: 第 5 层 /s4 不该抓
			if hl.has("/s4") {
				t.Error("后到种子越过了深度上限, /s4 不该被抓")
			}
		})
	}
}

// 对照: 抓取途中到达的种子并进当时的那一层, 行为和以前完全一样 ——
// 它们挂在当时已经走到的深度上, 只剩三层 (/seed /s1 /s2), 不是四层。
//
// 这是"早到"和"后到"的分界: 只有主循环结束之后 (队列空了或层数用完) 才取到的种子
// 才按平级入口从第 0 层算起。
func TestEarlyDeliveredSeedsKeepTheirDepth(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			time.Sleep(600 * time.Millisecond) // 第 0 层还在跑, 种子已经到了
			fmt.Fprint(w, `<html><body>home <a href="/a1">a1</a></body></html>`)
		case p == "/a1":
			fmt.Fprint(w, `<html><body>a1</body></html>`)
		case p == "/seed":
			fmt.Fprint(w, `<html><body>seed <a href="/s1">s1</a></body></html>`)
		case strings.HasPrefix(p, "/s") && len(p) > 2 && p[2] >= '0' && p[2] <= '9':
			n, _ := strconv.Atoi(p[2:])
			fmt.Fprintf(w, `<html><body>s%d <a href="/s%d">next</a></body></html>`, n, n+1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	var added <-chan struct{}
	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		added = rcLateSeedsAfter(cc, hl, "/", 0, []string{srv.URL + "/seed"}) // 首页请求已到、还在慢慢返回: 第 0 层正在跑
	})
	<-added
	want := []string{"/seed", "/s1", "/s2"}
	if got := rcSeedChain(hl); !rcSameStrings(got, want) {
		t.Errorf("抓取途中到达的种子应当接着第 1 层往下抓 %v, 实际 %v", want, got)
	}
}

// 对照: 没有后到种子时, 发出的请求序列一个字节都不变。
//
// 单并发让抓取顺序是确定的; 期望序列取自改动之前的实现。
// 分三种"没有种子"的情形: 没有种子门、种子门一开始就关了、种子门开着但一直没有种子 (到时关闭)。
func TestNoLateSeedsMeansIdenticalRequests(t *testing.T) {
	want := []string{
		"/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/", "/a1", "/a2",
	}
	for _, mode := range []string{"no-gate", "closed-gate", "gate-closes-empty"} {
		t.Run(mode, func(t *testing.T) {
			hl := &rcHits{}
			srv := rcChainSite(t, 2, hl)
			rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
				cfg.Concurrency = 1
				switch mode {
				case "closed-gate":
					g := make(chan struct{})
					close(g)
					cc.SetSeedGate(g)
				case "gate-closes-empty":
					g := make(chan struct{})
					cc.SetSeedGate(g)
					go func() {
						time.Sleep(300 * time.Millisecond)
						close(g)
					}()
				}
			})
			if got := hl.all(); !rcSameStrings(got, want) {
				t.Errorf("没有后到种子, 请求序列应当与改动前完全一致:\n  want %v\n  got  %v", want, got)
			}
		})
	}
}

// 上限之一: 后到种子多出来的那部分抓取合起来最多占 MaxPages 的四分之一。
//
// "多出来的部分" 指旧逻辑本来到不了的层。站点五层深、层数已经用完, 之后到的 30 个种子
// 旧逻辑一个都不会抓; 新逻辑最多抓 MaxPages/4 个, 其余记进 LateSeedsCapped。
func TestLateSeedsBeyondOldDepthAreCappedAtAQuarter(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added

	budget := 100 / lateSeedBudgetDiv
	if got := len(hl.pathsWithPrefix("/late/")); got != budget {
		t.Errorf("后到种子应当恰好抓 MaxPages/4 = %d 个, 实际 %d", budget, got)
	}
	if got := cw.LateSeedsCapped(); got != 30-budget {
		t.Errorf("被预算挡下的种子应当记 %d 个, 实际 %d", 30-budget, got)
	}
	// 总页数也没有超出: 主抓取 4 页 + 预算内的种子
	if got := len(cw.Pages()); got > 4+budget {
		t.Errorf("页数 %d 超出了 主抓取 4 + 预算 %d", got, budget)
	}
	// 不与已有的两本账重叠
	if byPages, _ := cw.Capped(); byPages != 0 {
		t.Errorf("全局页数上限没撞顶, 却记了 %d", byPages)
	}
	if dropped, _ := cw.HostCapped(); dropped != 0 {
		t.Errorf("没设单主机上限, 却记了 %d", dropped)
	}
}

// 对照: 旧逻辑本来就会抓的层不受这个四分之一限制, 与原来完全一样。
//
// 站点第 1 层就空了, 之后到的 30 个种子在旧逻辑里 (接着已用的深度) 是要被抓的。
// 页数上限 100 时预算只有 25, 但这些种子在"旧逻辑能到的层"上, 全部抓完, 不记任何截断。
func TestLateSeedsWithinOldDepthAreNotBudgeted(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 0, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		added = rcLateSeedsAfter(cc, hl, "/", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("旧逻辑本来就会抓这 30 个种子, 现在只抓了 %d 个", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("没有任何种子被挡, 却记了 %d", got)
	}
}

// 旧逻辑本来就会抓的后到种子 (深度循环还活着时到的) 不记单主机页数上限的账, 与原来完全一样。
//
// 单主机上限 10、后到 30 个种子, 站点第 1 层就空了: 旧逻辑把这 30 个全抓了 (它不给种子设单主机上限)。
// 一度改成一律记账, 只抓 10 个, 复审证明这比改动之前更差 —— 现在只对旧逻辑抓不到的那部分记账。
func TestLateSeedsWithinOldDepthIgnoreTheHostCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 0, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cc.MaxPagesPerHost = 10
		added = rcLateSeedsAfter(cc, hl, "/", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("旧逻辑本来就把这 30 个种子全抓 (不设单主机上限), 现在只抓了 %d 个", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("没有任何种子被挡, 却记了 %d", got)
	}
}

// 上限之二: 旧逻辑抓不到的那部分 (深度用完之后才到的种子) 记到单主机页数上限的账上。
//
// 站点五层深, 主循环把 MaxDepth=3 用完之后才送来 30 个种子: 这是主循环之外多出来的一轮,
// 单主机上限 10 要管着它, 被挡下的记进 LateSeedsCapped, 与 HostCapped 互不重叠。
// (原来这些种子绕过单主机上限: 通配符扫描里一个大主机的归档地址能把整批种子的名额挤光。)
func TestLateSeedsBeyondOldDepthCountAgainstHostCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 30)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cc.MaxPagesPerHost = 10
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added
	crawled := len(hl.pathsWithPrefix("/late/"))
	capped := cw.LateSeedsCapped()
	if capped == 0 {
		t.Fatalf("单主机上限 10 应当挡下一部分后到种子, 实际抓了 %d 个、没有挡任何一个", crawled)
	}
	if crawled+capped != 30 {
		t.Errorf("30 个种子要么抓了、要么被挡下记账: 抓 %d + 挡 %d = %d", crawled, capped, crawled+capped)
	}
	if crawled > 10 {
		t.Errorf("单主机上限 10, 后到种子不该抓超过 10 个, 实际 %d", crawled)
	}
	// 与 HostCapped 互不重叠, 汇总时可以直接相加
	if dropped, _ := cw.HostCapped(); dropped != 0 {
		t.Errorf("被挡下的种子不该同时记进 HostCapped, 实际 %d", dropped)
	}
}

// 页面上限照旧管着后到的种子: 页数已经撞顶时它们只记进原来的 cappedPages, 不发请求。
func TestLateSeedsRespectGlobalPageCap(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl)
	seeds := rcLateURLs(srv.URL, 10)
	var added <-chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 4 // 主抓取 (首页 + a1~a3) 正好用完
		added = rcLateSeedsAfter(cc, hl, "/a3", 300*time.Millisecond, seeds)
	})
	<-added
	if got := len(hl.pathsWithPrefix("/late/")); got != 0 {
		t.Errorf("页数上限已撞顶, 不该再抓后到种子, 实际抓了 %d 个", got)
	}
	if got := len(cw.Pages()); got != 4 {
		t.Errorf("页数应当停在上限 4, 实际 %d", got)
	}
	// 这 10 个是页数上限挡下的, 记在页数上限的账上 (加上主抓取里的 a4 一个),
	// 不该算到"后到种子预算"头上 —— 两本账互不重叠。
	if byPages, _ := cw.Capped(); byPages != 11 {
		t.Errorf("页数上限应当记 11 个 (a4 + 10 个种子), 实际 %d", byPages)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("种子是被页数上限挡下的, 不该记进 LateSeedsCapped, 实际 %d", got)
	}
}

// 种子门一直开着但没有种子, 抓取要能被取消而不是永远挂着。
func TestLateSeedWaitHonoursContext(t *testing.T) {
	hl := &rcHits{}
	srv := rcChainSite(t, 5, hl) // 五层深: 主循环因层数用完而结束, 之后进入等种子
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cw := New(cfg, nil)
	cw.SetSeedGate(make(chan struct{})) // 永不关闭
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cw.cli = httpx.New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cw.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("上下文已取消, 抓取却还挂在等种子上")
	}
}
