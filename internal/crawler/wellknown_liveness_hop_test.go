package crawler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 已发现主机死活判断 (originLiveness) 的两处缺口, 都是上一轮复审量出来的:
//
//  1. 失败记在"被请求的主机"名下, 可失败的可能是跳转链后一跳的另一个主机。存活主机的首页 302 到一个
//     域名已下线 (或端口已关) 的作用域内主机时, 抓取的错误是后一跳的 NXDOMAIN / 拨号被拒, 这个存活主机
//     却被记成"连不上", robots.txt 与 sitemap 整个不读 —— 而这一步 V4 (和它的读取阶段) 是读的。
//     客户端返回的 *url.Error 带着失败的那一跳的地址, 只有落在这个源自己身上的失败才说明这个源的死活。
//  2. 登记用的键要是 originKey(o) 而不是原始写法。别的测试的站点都是回环地址加显式端口, 两种写法恰好相同;
//     真实的 --url-file 与通配符种子写的是默认端口 (http://h/、https://h/、http://h:80/), 那里键对不上,
//     整个"死主机不读"就悄悄失效。

// 存活主机的 "/" 跳转到一个连不上的作用域内主机, robots.txt 却正常应答: 这个主机是活的, 它的 robots.txt
// 声明的入口要照读、照抓 (V4 就是这样)。跳转的落点分两种: 域名不存在, 和端口被拒。
func TestLiveHostRedirectingToADeadHostIsStillRead(t *testing.T) {
	for _, hop := range []string{"域名不存在", "拨号被拒"} {
		t.Run(hop, func(t *testing.T) {
			wkStartFakeDNS(t)
			apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) { wklHTML(w, "apex") })
			closed := wktHostSite(t, nil, nil)
			closedURL := closed.origin()
			closed.srv.Close() // 关掉之后这个地址拨号就被拒
			landing := "http://dead7.test:9/landing"
			if hop == "拨号被拒" {
				landing = closedURL + "/landing"
			}
			a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
				switch r.URL.Path {
				case "/":
					http.Redirect(w, r, landing, http.StatusFound)
				case "/robots.txt":
					fmt.Fprint(w, "User-agent: *\nDisallow: /adv-dir/\n")
				default:
					wklHTML(w, "a "+r.URL.Path)
				}
			})
			c := wktCrawler(t, wktRoots(apex), wktRoots(a), func(cfg *config.Config, _ *Crawler) {
				cfg.Retries = 2 // 默认值: 一个 Do 最多三次尝试, 三次都失败才是"确认"
				cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
				if u, err := url.Parse(closedURL); err == nil {
					cfg.AllowHosts = append(cfg.AllowHosts, u.Hostname())
				}
				cfg.MaxDepth = 1
			})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := c.Run(ctx); err != nil {
				t.Fatal(err)
			}

			// 改动之前不读已发现主机; V4 读 (这个主机的 "/" 抓不下来, 但它是活的, robots.txt 应答了)。
			if a.count("/robots.txt") == 0 || a.count("/adv-dir/") == 0 {
				t.Errorf("存活主机的 robots.txt 与它声明的入口都该读到, 它的请求: %v", a.requests())
			}
			if st := c.WellKnownStats(); st.HostUnreachable != 0 || st.Hosts != 1 {
				t.Errorf("首页跳转到死主机不等于这个主机是死的, 账目应是 读了 1 个、连不上 0 个: %+v", st)
			}
			if got := len(c.Pages()); got < 2 {
				t.Errorf("目标首页加上 /adv-dir/ 至少 2 页, 实际 %d", got)
			}
		})
	}
}

// 对照: 跳转那一跳出错不能让"真死的主机"也被放过 —— 死的种子主机照旧不读, 存活的 (含首页跳去死主机的) 照读。
// 三个种子主机混在一起: 真死的一个 (两个种子地址)、首页跳去死主机的存活主机、普通存活主机。
func TestDeadSeedHostsAreStillDroppedNextToARedirectingLiveHost(t *testing.T) {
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
	apex := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) { wklHTML(w, "apex") })
	a := newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "http://dead7.test:9/landing", http.StatusFound)
		case "/robots.txt":
			fmt.Fprint(w, "Disallow: /a-dir/\n")
		default:
			wklHTML(w, "a "+r.URL.Path)
		}
	})
	live := wklLiveHost(t)
	seeds := append(wktRoots(a, live), "http://dead1.test:9/p0?x=1", "http://dead1.test:9/p1?x=1")
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.Retries = 2
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		cfg.MaxDepth = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}

	if st := c.WellKnownStats(); st.HostUnreachable != 1 || st.Hosts != 2 {
		t.Errorf("死的只有 dead1 一个: 应读 2 个 (跳转的存活主机和普通存活主机)、连不上 1 个, 实际 %+v", st)
	}
	if a.count("/a-dir/") == 0 || live.count("/live-dir/") == 0 {
		t.Errorf("存活主机的入口都该被抓: a=%v live=%v", a.requests(), live.requests())
	}
	// dead1 上只该有种子地址自己的尝试 (每个 Do 至多三次), 没有多读的 robots.txt / sitemap.xml:
	// 两个种子共至多 2*3 次尝试, 每次尝试按上面标定出来的查询数算。
	if got, max := dns.queries("dead1"), perLookup*2*3; got > max {
		t.Errorf("dead1 的 DNS 查询 %d 次, 不该超过只抓种子地址时的 %d 次 (每次解析 %d 个查询)",
			got, max, perLookup)
	}
}

// 记死活的单元测试: 失败的那一跳落在这个源自己身上才算"连不上"; 落在别处、或者说不清落在哪里, 一律不算,
// 这个主机照旧读 (说不清时宁可多读两个请求, 也不冒把存活主机整个丢掉的险)。
func TestOriginLivenessBlamesOnlyTheHopThatFailed(t *testing.T) {
	nxErr := func(name string) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}}
	}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	hop := func(u string, inner error) error { return &url.Error{Op: "Get", URL: u, Err: inner} }
	// 客户端对已确认死域名的快速失败: 在发请求之前、只按被请求的主机名判, 错误里没有 *url.Error, 说的是被请求的主机自己,
	// 必须照样算"连不上" —— 认成"别处的失败"的话, 种子多的死主机反而认不出来 (喂入的种子主机在客户端里是权威主机,
	// 不进死域名表, 只有登记数超过上限之后多出来的主机才会走到这里, 所以真跑里不容易碰上, 形状只能在这里钉住)。
	failFast := fmt.Errorf("%w: %w", httpx.ErrHostUnresolvable, &net.DNSError{Err: "no such host", Name: "h.test", IsNotFound: true})

	const o = "http://h.test:8080"
	for _, tc := range []struct {
		name     string
		tracked  string
		target   string
		err      error
		wantDead bool
	}{
		{"失败的就是自己这一跳: 域名不存在", o, o + "/p", hop(o+"/p", nxErr("h.test")), true},
		{"失败的就是自己这一跳: 拨号被拒", o, o + "/p", hop(o+"/p", refused), true},
		{"自己这一跳, 跳转回自己的另一个路径也算", o, o + "/p", hop(o+"/elsewhere", nxErr("h.test")), true},
		{"默认端口的两种写法是同一个源", "http://h.test", "http://h.test/p", hop("http://h.test:80/x", nxErr("h.test")), true},
		{"快速失败没有 *url.Error, 说的是被请求的主机自己", o, o + "/p", failFast, true},
		{"跳转到另一个域名不存在的主机", o, o + "/", hop("http://dead7.test:9/landing", nxErr("dead7.test")), false},
		{"跳转到另一个端口被拒的主机", o, o + "/", hop("http://127.9.9.9:9/", refused), false},
		{"同主机换端口", o, o + "/", hop("http://h.test:9/", refused), false},
		{"同主机换协议 (升级到 https 后拨号被拒)", "http://h.test", "http://h.test/", hop("https://h.test/", refused), false},
		{"失败那一跳的地址解析不出来: 说不清就不算", o, o + "/p", hop("://bad", nxErr("h.test")), false},
		{"失败那一跳的地址是空的: 说不清就不算", o, o + "/p", hop("", nxErr("h.test")), false},
	} {
		l := newTestLiveness(tc.tracked)
		l.note(tc.target, tc.err)
		if answered, dead := l.verdict(tc.tracked); answered || dead != tc.wantDead {
			t.Errorf("%s: answered=%v dead=%v, 应为 false / %v", tc.name, answered, dead, tc.wantDead)
		}
	}

	// 记账口径不变: 判死要求失败"全都是"连不上。一次别处的失败 (记成 other) 之后, 哪怕又有自己这一跳的失败,
	// 也不判死 —— 说不清死活就照读 (与 V4 一致); 真死的主机不会有别处的失败, 因为它连第一跳都拨不通。
	l := newTestLiveness(o)
	l.note(o+"/a", hop("http://dead7.test:9/landing", nxErr("dead7.test"))) // 别处
	if _, dead := l.verdict(o); dead {
		t.Error("只有别处的失败, 不该判死")
	}
	l.note(o+"/b", hop(o+"/b", nxErr("h.test"))) // 自己
	if _, dead := l.verdict(o); dead {
		t.Error("有一次别处的失败在先, 保守起见不判死 (与 V4 一致: 照读)")
	}
	// 自己这一跳的失败加快速失败: 全都是"连不上", 判死; 应答过则永远是活的。
	l = newTestLiveness(o)
	l.note(o+"/a", hop(o+"/a", nxErr("h.test")))
	l.note(o+"/b", failFast)
	if _, dead := l.verdict(o); !dead {
		t.Error("自己这一跳的失败加上快速失败, 应判死")
	}
	l.note(o+"/c", nil)
	if answered, dead := l.verdict(o); !answered || dead {
		t.Errorf("应答过就是活的: answered=%v dead=%v", answered, dead)
	}
}

// 真实的 --url-file 与通配符种子写的是默认端口: http://h/、https://h/、http://h:80/、https://h:443/。
// 别的测试的站点都是回环地址加显式端口, 登记用原始写法 (而不是 originKey) 也能通过 ——
// 这里的种子全是默认端口写法, 键对不上就整个不认死主机。域名走假 DNS, 拨号之前就 NXDOMAIN,
// 不需要真的监听 80 / 443。
func TestDeadSeedHostsOnImplicitDefaultPortsAreRecognised(t *testing.T) {
	wkStartFakeDNS(t)
	apex := wktHostSite(t, nil, nil)
	seeds := []string{
		"http://dead1.test/a?x=1", "http://dead1.test/b?y=1", // 同一个主机两个地址
		"https://dead2.test/c",
		"http://DEAD3.test:80/d", // 大小写与显式默认端口
		"https://dead4.test:443/e",
		"http://dead5.test/",
	}
	const deadHosts, deadURLs = 5, 6
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.Retries = 2
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
		cfg.MaxDepth = 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.WellKnownStats(); st.HostUnreachable != deadHosts || st.Hosts != 0 {
		t.Errorf("默认端口写法的死种子主机应全部认出来 (%d 个), 不读: %+v", deadHosts, st)
	}
	// 死主机上的尝试数不该超过"种子数 x 三次" (多读 robots.txt 与 sitemap.xml 每个主机再多 6 次)。
	if dead := int(c.cli.Sent()) - len(apex.requests()); dead > deadURLs*3 {
		t.Errorf("死主机上的尝试 %d 次, 不该超过只抓种子地址时的 %d 次", dead, deadURLs*3)
	}
}

// 上一个测试的白盒版: 登记的键必须与第 0 层抓取时报上来的地址落在同一个源上, 默认端口的各种写法都一样。
// 第 0 层抓的是 normalizeURL 之后的地址 (去掉 :80 / :443), 登记的是种子里的原始写法。
func TestTrackedOriginKeysMatchTheFetchedSpelling(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	seeds := []string{
		"http://dead1.test/a?x=1",
		"https://dead2.test/c",
		"http://DEAD3.test:80/d",
		"https://dead4.test:443/e",
		"http://dead5.test:8080/f", // 显式非默认端口: 本来就对得上
	}
	c := wktCrawler(t, wktRoots(apex), seeds, func(cfg *config.Config, _ *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "*.test")
	})
	c.trackDiscoveredOrigins()
	if l := c.wkLive.p.Load(); l == nil || len(l.m) != len(seeds) {
		t.Fatalf("应登记 %d 个已发现主机, 实际 %+v", len(seeds), l)
	}
	for _, s := range seeds {
		c.noteOriginFetch(normalizeURL(s), errNX)
	}
	origins, _ := c.discoveredOrigins()
	kept, dropped := c.dropUnreachableOrigins(origins)
	if dropped != len(seeds) || len(kept) != 0 {
		t.Errorf("每个种子主机的抓取失败都该记到登记的源上: 去掉 %d 个 (应为 %d), 剩 %v", dropped, len(seeds), kept)
	}
}
