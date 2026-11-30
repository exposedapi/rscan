package engine

import (
	"context"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
)

// 通配符扫描探活出来的主机是 httpx.New 之后 discoverHosts 才追加进 cfg.SeedURLs 的,
// 客户端在 New 时只登记了当时的种子, 所以探活出来的主机得靠 protectDiscoveredHosts 补登记,
// 才享受到"扫描目标自己的主机永不进域名不存在记忆"的保护 (评审夹具 B3d: 不补登记时
// 一次超过重试窗口的假 NXDOMAIN 会让它被记成不存在)。

// startNXDNS 在本机起一个对什么都回 NXDOMAIN 的 UDP DNS 服务, 返回它的地址; queries 数收到的查询包。
func startNXDNS(t *testing.T, queries *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			// 问题段: 12 字节头之后是一串长度前缀的标签, 以 0 结尾, 再跟 4 字节 (类型+类)
			i := 12
			for i < n && buf[i] != 0 {
				i += int(buf[i]) + 1
			}
			end := i + 1 + 4
			if i >= n || end > n {
				continue
			}
			resp := append([]byte(nil), buf[:end]...)
			resp[2] = 0x81                             // QR=1, RD=1
			resp[3] = 0x80 | 3                         // RA=1 + RCODE=3 (NXDOMAIN)
			copy(resp[6:12], []byte{0, 0, 0, 0, 0, 0}) // 答案/权威/附加记录数清零
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

// 补登记之后, 探活发现的主机每个请求都付满三次尝试、什么都不记 (跟 BEFORE 一致);
// 没补登记的普通主机 (对照) 先有一段宽限期 (httpx 的 deadHostGrace, 2 秒: 期间每个请求也付满三次尝试),
// 跨过宽限期的那次确认之后才被记成不存在, 下一个请求是探针, 只解析一次。
// 用 DNS 查询数区分两者: 一次尝试 × 每次解析 per 个查询。
func TestProtectDiscoveredHostsKeepsThemOutOfTheDeadHostMemory(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if os.Getenv(k) != "" {
			t.Skip("环境里设了代理, 域名解析不在本机做, 这条测试不成立")
		}
	}
	var queries atomic.Int64
	dnsAddr := startNXDNS(t, &queries)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
	}}
	old := net.DefaultResolver
	net.DefaultResolver = resolver
	t.Cleanup(func() { net.DefaultResolver = old })

	cfg := config.Default()
	cfg.Targets = []string{"http://target.test/"}
	cfg.AllowHosts = []string{"*.test"}
	cfg.RateLimit = 0
	cfg.Retries = 2
	cfg.Timeout = 5 * time.Second
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)

	// 一次完整解析要发几个查询随本机 DNS 配置而异, 先量出来再按倍数断言
	queries.Store(0)
	_, _ = resolver.LookupHost(t.Context(), "measure.test")
	per := queries.Load()
	if per == 0 {
		t.Fatal("假 DNS 没收到查询, 测试前提不成立")
	}

	// 与 engine.Run 一样: 记下追加前的种子数, discoverHosts 追加探活出来的主机, 再补登记
	seedsBefore := len(cfg.SeedURLs)
	cfg.SeedURLs = append(cfg.SeedURLs, "http://disc.test/")
	protectDiscoveredHosts(cli, cfg, seedsBefore)

	do := func(host string) {
		_, _ = cli.Do(t.Context(), &model.Request{Method: "GET", URL: "http://" + host + "/x"})
	}
	// 三个请求, 其中第二个之前隔过宽限期 (取 httpx.DeadHostGrace 再加 0.2 秒余量, 不抄它的数字)
	three := func(host string) {
		do(host)
		time.Sleep(httpx.DeadHostGrace + 200*time.Millisecond)
		do(host)
		do(host)
	}
	// 两个主机同时走 (省一半的等待), 查询数合在一起数: 受保护的 3 个请求各付满三次解析 = 9 × per,
	// 普通主机 2 次完整确认 + 1 个探针 = 7 × per。哪一边的保护错了, 合计都对不上 (保护失效 14, 误保护 18)。
	queries.Store(0)
	var wg sync.WaitGroup
	for _, h := range []string{"disc.test", "plain.test"} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			three(h)
		}(h)
	}
	wg.Wait()
	if got := queries.Load(); got != 16*per {
		t.Errorf("受保护的探活主机 3 个请求共 %d 个查询 + 普通主机 2 次确认加 1 个探针共 %d 个查询 = %d, 实际 %d (受保护的若被记成不存在则少 %d 个)",
			9*per, 7*per, 16*per, got, 2*per)
	}
}

// 边界: 没有新追加的种子 (discoverHosts 没发现任何主机) 时不调用、不越界。
func TestProtectDiscoveredHostsHandlesNothingAppended(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"http://target.test/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	cli := httpx.New(cfg)
	protectDiscoveredHosts(cli, cfg, len(cfg.SeedURLs)) // 一个都没追加
	protectDiscoveredHosts(cli, cfg, 5)                 // 下标越过末尾: 不崩
	protectDiscoveredHosts(cli, cfg, -1)                // 非法下标: 不崩
}

// Run 里必须在 discoverHosts 之后立刻补登记: 光有函数没接上等于没保护 (探活发现的主机会被当成普通主机)。
// discoverHosts 要联网查子域, 这里没法整条跑, 所以直接校验 Run 的源码顺序。
func TestRunProtectsDiscoveredHostsRightAfterDiscovery(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	seeds := strings.Index(s, "seedsBefore := len(cfg.SeedURLs)")
	disc := strings.Index(s, "discoverHosts(ctx, cfg, opts, sink.Log)")
	prot := strings.Index(s, "protectDiscoveredHosts(cli, cfg, seedsBefore)")
	if seeds < 0 || disc < 0 || prot < 0 || !(seeds < disc && disc < prot) {
		t.Fatalf("engine.Run 应先记下种子数、调用 discoverHosts、再 protectDiscoveredHosts: 位置 %d / %d / %d", seeds, disc, prot)
	}
}
