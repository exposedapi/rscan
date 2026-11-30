package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// linkFarm 起一个站点: 首页链出 n 个互不相同的页面 (各自的路径不同,
// 所以端点签名也不同, 不会被"同一端点最多抓三个"那道闸门折叠掉)。
func linkFarm(t *testing.T, n int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&b, `<a href="/s%c/index">p%d</a>`, 'a'+i, i)
			}
			b.WriteString("</body></html>")
			fmt.Fprint(w, b.String())
			return
		}
		fmt.Fprint(w, "<html><body>leaf</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func crawlFarm(t *testing.T, srv *httptest.Server, tune func(*config.Config, *Crawler)) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1 // 单并发, 让"抓到第几个撞顶"是确定的
	c := New(cfg, nil)
	tune(cfg, c)
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("抓取失败: %v", err)
	}
	return c
}

// 页数在一层中途撞顶时, 没轮到抓的地址必须记进账里。
//
// 首页链出 26 个页面: 入队时页数才 1, 这 26 个全都过了 collect 里的页数检查。
// 之后逐个抓、抓到第 5 页时 crawlLevel 停下, 剩下的 22 个就这么被丢了 ——
// 原来这些不进任何计数, 结尾汇总会少报甚至完全不报, 而"页数撞顶了"
// 正是使用者最需要知道的一件事。
func TestPageCapMidLevelIsCounted(t *testing.T) {
	srv := linkFarm(t, 26)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 5 })

	pages := len(c.Pages())
	byPages, _ := c.Capped()
	if byPages == 0 {
		t.Fatalf("页数上限 5 把 26 个页面截断了, 却记成 0 个没抓")
	}
	// 一个页面要么抓了, 要么记在"因页数没抓"里, 不多不少。
	if got := pages + byPages; got != 27 {
		t.Errorf("已抓 %d + 因页数没抓 %d = %d, 应当等于站点总页数 27", pages, byPages, got)
	}
}

// 没撞顶时什么都不记: 误报截断会让每次扫描结尾都挂一条警告, 久了就没人看了。
func TestNoCapsRecordedWhenUnderLimits(t *testing.T) {
	srv := linkFarm(t, 6)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 100 })

	if byPages, byDepth := c.Capped(); byPages != 0 || byDepth != 0 {
		t.Errorf("没撞顶却记了截断: 页数 %d 深度 %d", byPages, byDepth)
	}
	if dropped, hosts := c.HostCapped(); dropped != 0 || len(hosts) != 0 {
		t.Errorf("没撞顶却记了单主机截断: %d %v", dropped, hosts)
	}
}

// 单主机页数上限撞顶时要记下少抓了多少、是哪个主机。
//
// 这道闸门原来是静默的, 而通配符扫描下它比全局页数上限更早卡住 ——
// 使用者调大"最多页数"毫无效果, 又看不到任何提示, 只会觉得工具没反应。
func TestHostCapIsRecorded(t *testing.T) {
	srv := linkFarm(t, 10)
	c := crawlFarm(t, srv, func(cfg *config.Config, cw *Crawler) {
		cfg.MaxPages = 1000
		cw.MaxPagesPerHost = 3
	})

	dropped, hosts := c.HostCapped()
	if dropped != 7 {
		t.Errorf("10 个链接、单主机上限 3, 应当少抓 7 个, 实际 %d", dropped)
	}
	if len(hosts) != 1 || hosts[0].Dropped != 7 {
		t.Fatalf("应当只有一个主机, 记 7 个, 实际 %+v", hosts)
	}
	if !strings.Contains(srv.URL, hosts[0].Host) {
		t.Errorf("记下的主机 %q 不是测试站点 %s", hosts[0].Host, srv.URL)
	}
	// 单主机上限撞顶不该算成全局页数上限撞顶: 两道闸门的解法不同。
	if byPages, _ := c.Capped(); byPages != 0 {
		t.Errorf("全局页数上限没撞顶, 却记了 %d", byPages)
	}
}

// 记账不能改变抓取本身。
//
// 页数上限是软上限: 检查发生在等并发槽位之前, 所以会多抓在途的那几个
// (超出量不超过并发数), 这是原来就有的行为, 历史记录里 1500 -> 1502 就是它。
// 这里把它钉住 —— 加计数的改动只该多出账目, 不该多抓也不该少抓一页。
func TestCountingDoesNotChangeWhatIsCrawled(t *testing.T) {
	srv := linkFarm(t, 26)
	c := crawlFarm(t, srv, func(cfg *config.Config, _ *Crawler) { cfg.MaxPages = 5 })
	if got := len(c.Pages()); got < 5 || got > 5+1 {
		t.Errorf("页数上限 5、并发 1, 抓到的页数应在 5 到 6 之间, 实际 %d", got)
	}
}
