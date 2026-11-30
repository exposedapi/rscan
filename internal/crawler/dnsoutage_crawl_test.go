package crawler

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 爬虫是闭环地排空队列的: 一个工作协程做完一个请求、立刻取下一个。客户端对"已确认不存在的域名"会让
// 后续请求在微秒内快速失败, 如果一次假的 NXDOMAIN (网络抖动、VPN 掉线: 记录里没有这个域名、过一会儿又有了)
// 一撑过完整的重试就把主机记成不存在, 队列里余下的链接会在 DNS 恢复之前被整个排空、永久丢掉 ——
// 改动之前每个失败的请求要阻塞约 0.6 秒 (三次尝试加两次退避), 只会丢中断期间恰好到达的那几个。
//
// 复审在 25 条指向 "第一次被问到之后 1.5 秒内答 NXDOMAIN" 的主机的链接上量过 (并发 1 / 3 / 10):
// 改动之前抓到 24 / 20 / 6 个页面, 之前一版 (宽限期之前) 只抓到 1 个。httpx 里的宽限期 (deadHostGrace) 把
// 这个用法追回改动之前的水平; 这里在爬虫层面钉住它, 并同时守住对立的另一面: 真死域名仍然便宜得多。
//
// 假 DNS 把解析器指到只听回环的 UDP 服务 (见 wkStartFakeDNS), 站点是回环上的 httptest, 用端口访问;
// 会改进程级默认解析器, 不能并行。设了代理环境变量时跳过: 带 .test 域名的请求会被代理带出本机。

func skipIfProxied(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if os.Getenv(k) != "" {
			t.Skipf("设了代理环境变量 %s: 带 .test 域名的请求会离开本机", k)
		}
	}
}

// linkedHostSite 起两个站点: 入口站 (回环地址, 是扫描目标) 链出 n 条指向 host:port 的链接,
// 链接上的站点记下每个 /p 请求。返回入口地址和链接站点的请求记录。
func linkedHostSite(t *testing.T, host string, n int) (root string, hits *rcHits) {
	t.Helper()
	hits = &rcHits{}
	linked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close") // 每个请求一条新连接: 数的是请求, 不是连接复用的运气
		fmt.Fprint(w, "<html><body>linked</body></html>")
	}))
	t.Cleanup(linked.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(linked.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	entry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= n; i++ {
			fmt.Fprintf(&b, `<a href="http://%s:%s/p%d?q=%d">l%d</a> `, host, port, i, i, i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(entry.Close)
	return entry.URL + "/", hits
}

// 只靠链接到达的主机 (不是目标、不是种子、从没应答过), DNS 在第一次被问到之后 1.5 秒内假答 NXDOMAIN:
// 并发 1 个工作协程闭环排空 25 条链接。改动之前约 24 个页面都抓得到 (只丢中断里恰好到达的那一两个);
// 没有宽限期的死域名记忆会在第一个请求之后把主机记成不存在, 余下的 24 条在微秒内全丢 (抓到 0 个)。
func TestLinkedHostWithAShortFalseNXDOMAINOutageIsStillCrawled(t *testing.T) {
	skipIfProxied(t)
	wkStartFakeDNS(t)
	const links = 25
	root, hits := linkedHostSite(t, "flaplong.test", links)

	rcCrawl(t, []string{root}, func(cfg *config.Config, c *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "flaplong.test")
		cfg.Concurrency = 1
		cfg.MaxDepth = 2
	})
	got := len(hits.pathsWithPrefix("/p"))
	// 改动之前抓到 24 个; 留出机器忙时多丢几个的余量, 但与"整条丢掉"(0 个) 仍隔得很开
	if got < 18 {
		t.Errorf("1.5 秒的假 NXDOMAIN 中断结束之后链接站点应抓到约 24/%d 个页面 (改动之前 24 个, 没有宽限期时 0 个), 实际 %d 个", links, got)
	}
}

// 对立的另一面: 真正下线的域名 (永远 NXDOMAIN) 的提速要保住。25 条链接, 一个工作协程:
// 改动之前每条都付满三次尝试 (25 × 3 = 75 次解析); 宽限期只让头几个请求付满价, 之后快速失败。
// 数假 DNS 收到的查询 (不靠时间): 必须远少于改动之前的 75 次解析, 而且一个页面也抓不到。
func TestLinkedDeadHostStillCostsFarLessThanBefore(t *testing.T) {
	skipIfProxied(t)
	dns := wkStartFakeDNS(t)
	const links = 25

	// 量出一次完整解析要发几个查询 (A / AAAA、搜索域随本机配置而异)
	if _, err := net.DefaultResolver.LookupHost(t.Context(), "deadprobe.test"); err == nil {
		t.Fatal("deadprobe.test 应解析失败")
	}
	perLookup := dns.queries("deadprobe.test")
	if perLookup < 1 {
		t.Fatal("假 DNS 一个查询都没收到, 夹具没有生效")
	}

	root, hits := linkedHostSite(t, "deadlong.test", links)
	rcCrawl(t, []string{root}, func(cfg *config.Config, c *Crawler) {
		cfg.AllowHosts = append(cfg.AllowHosts, "deadlong.test")
		cfg.Concurrency = 1
		cfg.MaxDepth = 2
	})
	if got := len(hits.all()); got != 0 {
		t.Errorf("永远解析不了的主机不该有任何请求到达, 实际 %d 个", got)
	}
	before := links * 3 * perLookup // 改动之前: 每条链接付满三次解析
	got := dns.queries("deadlong.test")
	t.Logf("死主机上的 DNS 查询: %d 个 (改动之前 %d 个, 每次解析 %d 个查询)", got, before, perLookup)
	if got*10 > before*6 {
		t.Errorf("死主机应远比改动之前便宜: 查询 %d 个, 改动之前 %d 个 (应不超过 60%%)", got, before)
	}
	if got < 3*perLookup {
		t.Errorf("至少第一个请求要付满三次解析 (%d 个查询), 实际 %d 个", 3*perLookup, got)
	}
}
