package crawler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 已发现主机 (只出现在 cfg.SeedURLs 里的主机) 的 robots.txt 与 sitemap 读取, 有两个被复审量出来
// "比改动之前更差"的地方, 这个文件把它们钉死:
//
//  1. 死主机 (--url-file / 通配符里域名已经不存在的): 读取阶段给每个死主机多发 robots.txt 和 sitemap.xml
//     两个请求, 每个请求都要付满 (1+Retries) 次尝试。40 个死主机: 请求 266 -> 511, DNS 查询 480 -> 960。
//  2. 读取阶段排在第 0 层之前: 一个把 robots.txt 挂着不回的主机让第一个目标请求白等整个阶段时限
//     (改动之前 1ms, 之后 10s)。
//
// 这个文件里的测试只用 Run、Sent 和公共的构造函数, 不引用任何新增符号, 能原样放到改动之前的代码上跑 ——
// 那正是"改前失败"的证据。断言都是请求数、DNS 查询数这类不靠运气的量, 时间只留了很宽的余量。

// wklHTML 是一个最小的 HTML 页面。
func wklHTML(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, "<html><body>"+body+"</body></html>")
}

// wklFirstHit 记下某个站点上第一次请求 "/" 的时刻: 用来量"第一个目标请求什么时候到"。
type wklFirstHit struct {
	mu sync.Mutex
	t  time.Time
}

func (f *wklFirstHit) note(path string) {
	if path != "/" {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.t.IsZero() {
		f.t = time.Now()
	}
}

func (f *wklFirstHit) since(start time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.t.IsZero() {
		return -1
	}
	return f.t.Sub(start)
}

// wklLiveHost 是一个存活的已发现主机: robots.txt 声明 /live-dir/, 页面都是普通 HTML。
func wklLiveHost(t *testing.T) *wktSite {
	return newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /live-dir/\n")
		default:
			wklHTML(w, "live "+r.URL.Path)
		}
	})
}

// 死主机 (域名不存在) 不该比没有"读已发现主机"这一步时多花任何请求和 DNS 查询, 也不该拖住第一个目标请求。
//
// 死主机的种子地址本来就要抓 (改动之前就抓), 每个 Do 付满 (1+Retries)=3 次尝试; 那次抓取的结果免费告诉我们
// 这个主机是死的, 再去读它的 robots.txt 和 sitemap 只是白付两个 Do (6 次尝试)。
// 存活主机照读, 入口照采纳。
func TestDeadSeedHostsCostNothingExtraAndDoNotDelayTheFirstRequest(t *testing.T) {
	for _, urlsPerHost := range []int{1, 2} {
		t.Run(fmt.Sprintf("每个死主机%d个种子", urlsPerHost), func(t *testing.T) {
			dns := wkStartFakeDNS(t)

			// 先量出一次失败解析要发几个 DNS 查询。这个数随本机配置变:
			// Linux 上 /etc/resolv.conf 的 search 域会让解析器把名字拼上每个后缀各试一遍,
			// 而 NXDOMAIN 不像成功解析那样能提前收手, 整张搜索表都得走完 ——
			// 于是一次解析远不止 A / AAAA 两个查询 (CI 的 ubuntu runner 上实测是本机的两倍)。
			// 写死 2 的话, 这条断言量的就不是被测行为, 而是跑它的那台机器。
			if _, err := net.DefaultResolver.LookupHost(t.Context(), "deadprobe.test"); err == nil {
				t.Fatal("deadprobe.test 应解析失败")
			}
			perLookup := dns.queries("deadprobe.test")
			if perLookup < 1 {
				t.Fatal("假 DNS 一个查询都没收到, 夹具没有生效")
			}
			var first wklFirstHit
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				first.note(r.URL.Path)
				if r.URL.Path == "/" {
					wklHTML(w, "apex")
					return
				}
				http.NotFound(w, r)
			})
			live := wklLiveHost(t)

			const deadHosts = 6
			seeds := []string{live.origin() + "/"}
			deadURLs := 0
			for i := 1; i <= deadHosts; i++ {
				for j := 0; j < urlsPerHost; j++ {
					seeds = append(seeds, fmt.Sprintf("http://dead%d.test:9/p%d?x=1", i, j))
					deadURLs++
				}
			}
			c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
				cfg.Retries = 2 // 默认值: 一个 Do 最多三次尝试, 假 NXDOMAIN 靠它吸收
				cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
				cfg.MaxDepth = 1
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			start := time.Now()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}

			// 死主机上的请求数 = 客户端总尝试数 - 服务端真的收到的 (存活主机上尝试一次就收到一次)。
			// 没有任何额外读取时, 恰好是 "种子数 x 三次尝试" (改动之前的花费); 多读 robots.txt 和 sitemap.xml
			// 每个死主机再多 6 次。
			deadAttempts := int(c.cli.Sent()) - len(apex.requests()) - len(live.requests())
			if want := deadURLs * 3; deadAttempts != want {
				t.Errorf("死主机上的请求数应恰为 %d (%d 个种子 x 3 次尝试, 不多读 robots.txt / sitemap), 实际 %d",
					want, deadURLs, deadAttempts)
			}
			// DNS 查询: 每个种子每次尝试解析一次, 不该比 "种子数 x 三次尝试" 更多。
			// 减掉标定那次 —— deadprobe.test 也是 "dead" 开头, 会被算进来。
			if got, max := dns.queries("dead")-perLookup, perLookup*deadURLs*3; got > max {
				t.Errorf("死主机的 DNS 查询 %d 次, 不该超过没有读取阶段时的 %d 次 (每次解析 %d 个查询)",
					got, max, perLookup)
			} else if got < deadURLs*3 {
				t.Errorf("测试前提不成立: 死主机的 DNS 查询只有 %d 次, 假 DNS 没有接管解析", got)
			}

			// 第一个目标请求不等在死主机后面。改动之前它要等在 6 个死主机的 robots.txt + sitemap 重试后面
			// (每个 Do 光退避就 0.6s, 两个串行 >= 1.2s); 现在是毫秒级。留很宽的余量, 只防退化。
			if d := first.since(start); d < 0 || d > 700*time.Millisecond {
				t.Errorf("第一个目标页面请求应在 0.7s 之内, 实际 %v", d)
			}

			// 存活的已发现主机照读: robots.txt 里声明的目录被抓了。
			if live.count("/live-dir/") == 0 {
				t.Errorf("存活主机的 robots.txt 入口没有被抓, 它的请求: %v", live.requests())
			}
			if st := c.WellKnownStats(); st.Hosts != 1 {
				t.Errorf("只有存活的那一个主机应被读取, 账目 %+v", st)
			}
		})
	}
}

// 一个把 robots.txt 和 sitemap 挂着不回的已发现主机, 不该拖住第一个目标请求。
//
// 读取阶段原来排在第 0 层之前, 挂着的主机让整个阶段跑满时限 (默认 10 秒) 才轮到第一个目标请求,
// 而改动之前这是 1 毫秒。现在读取排在第 0 层之后: 目标请求马上就发, 存活主机的入口照样采纳。
// 单并发的时候在途闸门只有一个位置, 也不能让挂着的请求占住它挡在目标请求前面。
func TestTarpitDiscoveredHostDoesNotDelayTheFirstTargetRequest(t *testing.T) {
	for _, conc := range []int{1, 4, 10} {
		t.Run(fmt.Sprintf("并发%d", conc), func(t *testing.T) {
			old := discoveredPhaseTimeout
			discoveredPhaseTimeout = 3 * time.Second // 只为让测试不必真等默认时限
			t.Cleanup(func() { discoveredPhaseTimeout = old })

			var first wklFirstHit
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				first.note(r.URL.Path)
				if r.URL.Path == "/" {
					wklHTML(w, "apex")
					return
				}
				http.NotFound(w, r)
			})
			live := wklLiveHost(t)
			release := make(chan struct{})
			hang := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				if r.URL.Path == "/robots.txt" || r.URL.Path == "/sitemap.xml" {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				wklHTML(w, "hang host page")
			})
			defer close(release) // 挂着的处理器要在服务器关闭之前放走

			c := wktCrawler(t, wktRoots(apex), wktRoots(live, hang), func(cfg *config.Config, _ *Crawler) {
				cfg.Concurrency = conc
				cfg.MaxDepth = 1
				cfg.Timeout = 15 * time.Second // 与默认一致: 单个请求的超时盖不住阶段时限
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			start := time.Now()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}
			total := time.Since(start)

			// 改动之前第一个目标请求要等满阶段时限 (这里 3 秒)。要求 1 秒之内: 留了三倍的余量。
			if d := first.since(start); d < 0 || d > time.Second {
				t.Errorf("挂着的已发现主机让第一个目标请求等了 %v, 应在 1s 之内", d)
			}
			// 阶段时限本身仍然生效: 整个扫描不会等挂着的主机超过它 (加上抓取本身的余量)。
			if total > 3*time.Second+2*time.Second {
				t.Errorf("整个扫描跑了 %v: 挂着的主机不该拖过阶段时限 (3s)", total)
			}
			// 并发 1 时唯一的在途位置被挂着的请求占到阶段时限, 别的主机的读取可能排不上 ——
			// 老代码同样如此; 并发够用时存活主机的入口必须照样采纳。
			if conc >= 4 && live.count("/live-dir/") == 0 {
				t.Errorf("存活主机的 robots.txt 入口没有被抓, 它的请求: %v", live.requests())
			}
		})
	}
}

// 对照: 已发现主机的入口仍然是第 0 层的入口, 后代拿到完整的深度。
//
// 读取挪到第 0 层之后时, 最省事的写法是把读到的入口当作"途中到达的种子"送进下一层 —— 那样它们的
// 深度多一层, 最深的那一层页面就抓不到了。这里用一条深度刚好等于 --depth 的链验证: robots.txt 声明 /d0/,
// /d0/ -> /d1/ -> /d2/, --depth 2 时 /d2/ 必须被抓到 (改动之前也是)。
func TestDiscoveredSeedsKeepTheirFullDepth(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /d0/\n")
		case "/d0/":
			wklHTML(w, `<a href="/d1/">next</a>`)
		case "/d1/":
			wklHTML(w, `<a href="/d2/">next</a>`)
		case "/d2/":
			wklHTML(w, `<a href="/d3/">next</a>`)
		case "/d3/":
			wklHTML(w, "too deep")
		default:
			wklHTML(w, "h "+r.URL.Path)
		}
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxDepth = 2
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/d0/", "/d1/", "/d2/"} {
		if h.count(p) == 0 {
			t.Errorf("%s 应被抓到 (入口是第 0 层, --depth 2 走得到第 2 层), 请求: %v", p, h.requests())
		}
	}
	if h.count("/d3/") != 0 {
		t.Errorf("/d3/ 超出 --depth 2, 不该被抓: %v", h.requests())
	}
}

// 对照: 页数上限撞顶时, 第 0 层里没轮到的地址 (含已发现主机的入口) 仍然记进 cappedPages,
// 与老代码里"入口在第 0 层的队列里"的记法一样。
//
// 第 0 层 = 目标首页 + 种子首页 + 6 个 robots 入口 = 8 个地址, --max-pages 6。守恒的是"每个地址要么抓了、
// 要么记进被页数上限挡下的账里", 一个都不能凭空消失 (页数上限的检查在派发时做, 单并发下比抓完慢一拍,
// 所以抓 7 个、挡下 1 个 —— 改动之前也是这样, 这里不钉具体拆分)。
func TestDiscoveredSeedsCountAgainstThePageCapAtLevelZero(t *testing.T) {
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/" {
			wklHTML(w, "apex")
			return
		}
		http.NotFound(w, r)
	})
	h := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		if r.URL.Path == "/robots.txt" {
			var b strings.Builder
			for i := 0; i < 6; i++ {
				fmt.Fprintf(&b, "Disallow: /dir%d/\n", i)
			}
			fmt.Fprint(w, b.String())
			return
		}
		wklHTML(w, "h "+r.URL.Path)
	})
	c := wktCrawler(t, wktRoots(apex), wktRoots(h), func(cfg *config.Config, cw *Crawler) {
		cfg.MaxPages = 6
		cfg.Concurrency = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	byPages, _ := c.Capped()
	if byPages == 0 {
		t.Errorf("--max-pages 6 撞顶了, 没轮到的地址应记进被页数上限挡下的账里, 实际 0 (抓了 %d 页)", len(c.Pages()))
	}
	if got := len(c.Pages()) + byPages; got != 8 {
		t.Errorf("第 0 层的 8 个地址要么抓了要么记账, 抓 %d + 记账 %d = %d, 应为 8", len(c.Pages()), byPages, got)
	}
}
