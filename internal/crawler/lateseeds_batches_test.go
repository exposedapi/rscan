package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 后到种子不止一批: 引擎在 recon.go 里先送一批子域种子、几分钟后再送一批归档地址。
//
// 第一批的抓取还在跑的时候第二批到了 —— 原来 (未改动的基线) 是在下一层开头并进队列,
// 只受页数上限约束、不设额外预算。后到种子那一轮 (crawlLateSeeds) 一度改成
// "等第一批的全部波次跑完, 再把第二批当成新的一批、并且已用的深度接着算",
// 第一批只要把影子深度推过 MaxDepth, 第二批就落进 MaxPages/4 的预算里、被裁掉一部分:
// 基线抓得到的页面反而抓不到了。修法是照基线的样子, 在波次循环里把途中到达的种子并进队列。

// rcWaitHit 等站点收到 req 这个请求 (最多 20 秒)。
func rcWaitHit(hl *rcHits, req string) {
	for dl := time.Now().Add(20 * time.Second); !hl.has(req) && time.Now().Before(dl); {
		time.Sleep(5 * time.Millisecond)
	}
}

// rcTwoBatchSite 起一个"第一批的第 0 波被卡住"的站点:
//
//	/                主站, 没有出链 (主循环第 0 层就空了, 后面全归后到种子那一轮)
//	<first>          第一批种子, 被卡住直到 release 关闭, 然后链向 /chain/1
//	/chain/<n>       无穷链
//	<second>         第二批里的链头 (可空), 链向 /t/1; /t/<n> 是另一条无穷链
//	/late/<n>        叶子页
//
// 卡在站点这一侧、而不是靠定时: 第二批一定是在第一批的某一波正在抓的时候送进来的,
// 与机器快慢无关。
func rcTwoBatchSite(t *testing.T, hl *rcHits, first, second string, release <-chan struct{}) *httptest.Server {
	t.Helper()
	num := func(p, prefix string) (int, bool) {
		if !strings.HasPrefix(p, prefix) {
			return 0, false
		}
		n, err := strconv.Atoi(strings.TrimPrefix(p, prefix))
		return n, err == nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body>home</body></html>`)
		case p == first:
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
			fmt.Fprint(w, `<html><body><a href="/chain/1">n</a></body></html>`)
		case second != "" && p == second:
			fmt.Fprint(w, `<html><body><a href="/t/1">n</a></body></html>`)
		case strings.HasPrefix(p, "/chain/"):
			n, _ := num(p, "/chain/")
			fmt.Fprintf(w, `<html><body><a href="/chain/%d">n</a></body></html>`, n+1)
		case strings.HasPrefix(p, "/t/"):
			n, _ := num(p, "/t/")
			fmt.Fprintf(w, `<html><body><a href="/t/%d">n</a></body></html>`, n+1)
		case strings.HasPrefix(p, "/late/"):
			fmt.Fprint(w, `<html><body>leaf</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 第二批在第一批的第 0 波抓取途中到达: 30 个叶子种子一个都不能被预算裁掉。
//
// 未修复时: 第一批的链把影子深度推过 MaxDepth, 第二批等到第一批收工才开始, 落进 MaxPages/4 的预算,
// 100/4=25 里第一批的链页先占了一个, 叶子只抓到 24 个、lateCapped=6。
// 基线 (未改动的逻辑) 在下一层开头就把它们并进队列, 三十个全抓。
func TestTwoLateBatchesSecondIsNotBudgeted(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcTwoBatchSite(t, hl, "/seedA", "", release)

	var done chan struct{}
	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/")
			time.Sleep(300 * time.Millisecond) // 让主循环先空掉, 第一批才算"后到"
			cc.AddSeeds([]string{srv.URL + "/seedA"})
			rcWaitHit(hl, "/seedA")
			cc.AddSeeds(rcLateURLs(srv.URL, 30)) // 第一批的第 0 波还卡着
			close(release)
		}()
	})
	<-done

	if got := len(hl.pathsWithPrefix("/late/")); got != 30 {
		t.Errorf("途中到达的 30 个叶子种子应当全抓 (基线就是全抓), 实际 %d/30", got)
	}
	if got := cw.LateSeedsCapped(); got != 0 {
		t.Errorf("30 个叶子远在页数上限之内, 不该有任何一个记进 lateCapped, 实际 %d", got)
	}
	// 第一批自己的链照旧往下走 (基线在深度上限之内走到 /chain/2, 这里至少同样多)
	if got := len(hl.pathsWithPrefix("/chain/")); got < 2 {
		t.Errorf("第一批的链应当至少抓到 /chain/2, 实际 %v", hl.pathsWithPrefix("/chain/"))
	}
}

// 对照: 影子深度已经超过 MaxDepth 时到达的一批, 基线一个都不会去抓 (深度循环已经结束),
// 现在把它当作和起始目标平级的新一批、从第 0 层重新数深度 —— 不能被并进第一批中途的队列,
// 那样它只剩不到一整轮的层数。
//
// 主站五层深, 主循环用完层数 (影子深度 = 4 > MaxDepth=3); 第一批 /seed 的第 0 波被卡住时,
// 第二批 /seed2 到达。第二批应当拿到完整的四层: /seed2 -> /t/1 -> /t/2 -> /t/3。
// 如果把途中到达的种子不加区分地并进第一批中途的波次, 它只剩三层, /t/3 就抓不到了。
func TestLateBatchBeyondOldDepthKeepsFullDepth(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcDeepMainSite(t, hl, release)

	var done chan struct{}
	_ = rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/a3")
			time.Sleep(300 * time.Millisecond) // 主循环在 /a3 这一层之后就用完层数了
			cc.AddSeeds([]string{srv.URL + "/seed"})
			rcWaitHit(hl, "/seed")
			cc.AddSeeds([]string{srv.URL + "/seed2"}) // 第一批的第 0 波还卡着
			close(release)
		}()
	})
	<-done

	for _, want := range []string{"/seed", "/chain/1", "/chain/2", "/chain/3", "/seed2", "/t/1", "/t/2", "/t/3"} {
		if !hl.has(want) {
			t.Errorf("两批都该拿到完整的四层深度, 少了 %s; 实际请求 %v", want, hl.all())
		}
	}
}

// rcDeepMainSite 起一个五层深主站 (/ -> /a1 ... /a5) 同时承载两条种子链的站点。
func rcDeepMainSite(t *testing.T, hl *rcHits, release <-chan struct{}) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		link := func(prefix string, n int) {
			fmt.Fprintf(w, `<html><body><a href="%s%d">n</a></body></html>`, prefix, n)
		}
		atoi := func(prefix string) int {
			n, _ := strconv.Atoi(strings.TrimPrefix(p, prefix))
			return n
		}
		switch {
		case p == "/":
			link("/a", 1)
		case strings.HasPrefix(p, "/a"):
			if n := atoi("/a"); n < 5 {
				link("/a", n+1)
			} else {
				fmt.Fprint(w, `<html><body>end</body></html>`)
			}
		case p == "/seed":
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
			link("/chain/", 1)
		case p == "/seed2":
			link("/t/", 1)
		case strings.HasPrefix(p, "/chain/"):
			link("/chain/", atoi("/chain/")+1)
		case strings.HasPrefix(p, "/t/"):
			link("/t/", atoi("/t/")+1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 第二批在第一批的波次途中并进队列之后, 要拿到完整的深度。
//
// 第二批是 /seedB -> /t/1 -> /t/2 -> /t/3 一条链。基线 (未改动的逻辑) 把它当成跟起始目标平级的
// 一批, 后代能走满 MaxDepth 层, 四页都抓得到; 修补版本一度让它接着第一批剩下的层数走,
// 第二批最深的一层 (/t/3) 就丢了 —— 覆盖面比基线小。并进来的种子要从第 0 层重新算。
func TestMergedSecondBatchKeepsItsFullDepth(t *testing.T) {
	hl := &rcHits{}
	release := make(chan struct{})
	srv := rcTwoBatchSite(t, hl, "/seedA", "/seedB", release)

	var done chan struct{}
	_ = rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.MaxPages = 100
		gate := make(chan struct{})
		done = make(chan struct{})
		cc.SetSeedGate(gate)
		go func() {
			defer close(done)
			defer close(gate)
			rcWaitHit(hl, "/")
			time.Sleep(300 * time.Millisecond)
			cc.AddSeeds([]string{srv.URL + "/seedA"})
			rcWaitHit(hl, "/seedA")
			cc.AddSeeds([]string{srv.URL + "/seedB"}) // 第一批的第 0 波还卡着
			close(release)
		}()
	})
	<-done

	for _, want := range []string{"/seedB", "/t/1", "/t/2", "/t/3"} {
		if !hl.has(want) {
			t.Errorf("第二批的链应当走满深度, 缺 %s (抓到的 /t/: %v)", want, hl.pathsWithPrefix("/t/"))
		}
	}
}
