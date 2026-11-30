package crawler

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 对照用例: 已发现主机的 robots.txt / sitemap 挪到第 0 层之后读, 老代码 (先读、再抓第 0 层) 拿到的
// 覆盖面一个都不能少。这个文件里的测试只用 Run 和公共的构造函数, 能原样放到改动之前的代码上跑
// (那时它们也通过 —— 是"没有变差"的证据, 不是"改前失败"的证据)。

// 存活的已发现主机: robots.txt 声明的目录和只出现在 sitemap 里的页面, 都要被 Run 抓到;
// 同一批种子里有连不上的主机 (拨号被拒) 也不影响它们。
func TestLiveDiscoveredHostSeedsAreCrawledThroughRun(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	live := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /admin-area/\nSitemap: "+o+"/sm.xml\n")
		case "/sm.xml":
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprint(w, wktURLSet(o+"/only-in-sitemap?q=1"))
		default:
			wklHTML(w, "live "+r.URL.Path)
		}
	})
	gone := wktHostSite(t, nil, nil)
	goneURL := gone.origin() + "/"
	gone.srv.Close() // 拨号被拒

	c := wktCrawler(t, wktRoots(apex), []string{goneURL, live.origin() + "/"}, func(cfg *config.Config, _ *Crawler) {
		cfg.MaxDepth = 1
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if live.count("/admin-area/") == 0 {
		t.Errorf("robots.txt 里声明的目录没有被抓: %v", live.requests())
	}
	if live.count("/only-in-sitemap") == 0 {
		t.Errorf("只在 sitemap 里的页面没有被抓: %v", live.requests())
	}
	if st := c.WellKnownStats(); st.HostSeeds != 2 {
		t.Errorf("应采纳 2 个入口 (robots 目录 + sitemap 页面), 账目 %+v", st)
	}
}

// 途中到达的种子 (引擎里归档 / 子域侦察并行跑, 结果从 AddSeeds 送进来) 仍然并进第 0 层,
// 与已发现主机的入口一起抓, 后代拿到完整的深度: --depth 1 时种子的链接 (第 1 层) 要被抓到。
//
// 读取挪到第 0 层之后, 最省事的写法是不管途中到达的种子、留给下一层去并 —— 那样它们的深度多一层,
// 链接就抓不到了。应有的顺序 (与老代码一样) 是: 起始目标、喂入的 URL、目标源入口、已发现主机入口、
// 途中到达的种子, 全在第 0 层。
func TestPendingSeedsStillJoinTheFirstLevelAlongsideDiscoveredSeeds(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/late-seed/":
			wklHTML(w, `<a href="/late-child/">child</a>`)
		default:
			wklHTML(w, "apex "+r.URL.Path)
		}
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /from-robots/\n")
		case "/from-robots/":
			wklHTML(w, `<a href="/robots-child/">child</a>`)
		default:
			wklHTML(w, "h "+r.URL.Path)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxDepth = 1
		cfg.Concurrency = 1
	})
	c.AddSeeds([]string{apex.origin() + "/late-seed/"})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if h.count("/robots-child/") == 0 {
		t.Errorf("已发现主机的入口是第 0 层, --depth 1 该走到它的链接: %v", h.requests())
	}
	if apex.count("/late-child/") == 0 {
		t.Errorf("途中到达的种子并进第 0 层, --depth 1 该走到它的链接: %v", apex.requests())
	}
}

// 没有任何已发现主机 (单目标扫描) 时 Run 完全走原来的路径: 第 0 层只抓一批, 请求数与读取阶段无关。
func TestSingleTargetScanIsUnaffectedByTheDiscoveredPhase(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/":
			wklHTML(w, `<a href="/a">a</a>`)
		case "/a":
			wklHTML(w, "a")
		default:
			http.NotFound(w, r)
		}
	})
	c := wktCrawler(t, wktRoots(apex), nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// 目标源: robots.txt + sitemap.xml + sitemap_index.xml, 页面: / 和 /a
	if got := len(apex.requests()); got != 5 {
		t.Errorf("单目标扫描应恰好 5 个请求, 实际 %d: %v", got, apex.requests())
	}
}
