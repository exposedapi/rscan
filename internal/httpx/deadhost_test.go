package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// 这一组测试都不碰真实网络: 通过替换 Transport 的拨号函数来制造各种失败,
// 或者用本机的假 DNS 服务让 Go 自带的解析器给出真正的 NXDOMAIN。
// 域名一律用 .test (RFC 6761 保留), 万一拨号没被截住也不会解析到任何真实主机。

// dialLog 按主机名统计 Transport 的拨号次数。一次尝试对应一次拨号 (连接不复用时)。
type dialLog struct {
	mu sync.Mutex
	n  map[string]int
}

func (d *dialLog) hit(host string) {
	d.mu.Lock()
	if d.n == nil {
		d.n = map[string]int{}
	}
	d.n[host]++
	d.mu.Unlock()
}

func (d *dialLog) get(host string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n[host]
}

// dialFunc 是 Transport.DialContext 的签名。
type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// newDeadHostClient 造一个授权 *.example.test 的客户端, 拨号全部交给 dial。
// 关掉环境代理: 否则本机设了 HTTP_PROXY 时拨号会绕到代理上, 测试就不再确定了。
func newDeadHostClient(t *testing.T, dial dialFunc, mut func(*config.Config)) *Client {
	t.Helper()
	c := newTestClient(t, "http://example.test/", func(cfg *config.Config) {
		cfg.Retries = 2
		if mut != nil {
			mut(cfg)
		}
	})
	tr := c.http.Transport.(*http.Transport)
	tr.Proxy = nil
	tr.DialContext = dial
	return c
}

// failingDial 造一个拨号函数: errFor 给出哪个主机名拨号失败以及失败的样子,
// 其余主机 (这里只有 live) 直连 liveAddr。每次拨号都记进 log。
func failingDial(dials *dialLog, liveAddr string, errFor func(host string) error) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		dials.hit(host)
		if err := errFor(host); err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
		return (&net.Dialer{}).DialContext(ctx, network, liveAddr)
	}
}

func nxdomain(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func getReq(url string) *model.Request {
	return &model.Request{Method: http.MethodGet, URL: url}
}

func liveServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>live</html>"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 定论式的 DNS "no such host" 不该重试。
//
// NXDOMAIN 也照旧重试 (跟改动之前一样): 假 NXDOMAIN 并不罕见, 退避重试之间的这点时间
// 能把网络抖动吸收掉。三次都是 NXDOMAIN 才算确认 —— 第一次付满三次尝试的代价, 之后才靠记忆省。
func TestNoSuchHostIsRetriedLikeBefore(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)

	_, err := c.Do(t.Context(), getReq("http://gone.example.test/a"))
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("应当把 DNS 的 no such host 原样交出去, 实际 %v", err)
	}
	if errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("第一次失败是真实的传输错误, 不该是快速失败: %v", err)
	}
	if got := dials.get("gone.example.test"); got != 3 {
		t.Errorf("第一次要付满三次尝试 (跟改动之前一样), 实际拨号 %d 次", got)
	}
	if c.Sent() != 3 || c.Failures() != 3 {
		t.Errorf("应记 3 次尝试 3 次失败, 实际 sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// 一次瞬时抖动 (第一次拨号给了 NXDOMAIN, 随后恢复) 被退避重试吸收: 请求成功, 主机不会被记成不存在。
// 这条锁住的是"不比改动之前更糟": 改动之前重试能救回来, 现在也必须能。
func TestTransientNXDOMAINIsAbsorbedByRetry(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var calls atomic.Int32
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if calls.Add(1) == 1 {
			return nxdomain(h)
		}
		return nil
	}), nil)

	resp, err := c.Do(t.Context(), getReq("http://flap.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("一次瞬时的 NXDOMAIN 应被重试救回来: %v", err)
	}
	if c.dead.size() != 0 {
		t.Error("救回来的主机不该被记成不存在")
	}
	if _, err := c.Do(t.Context(), getReq("http://flap.example.test/x")); err != nil {
		t.Errorf("后续请求应照常成功: %v", err)
	}
}

// 应答过的主机永远不会被记成不存在: 哪怕之后来一阵持续的假 NXDOMAIN, 也每个请求照常重试,
// 一个都不会被静默丢掉; 恢复之后立刻就能用。(改动之前是重试; 现在必须一样。)
func TestAnsweredHostIsNeverMarkedDead(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var down atomic.Bool
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if down.Load() {
			return nxdomain(h)
		}
		return nil
	}), nil)

	// 关掉长连接复用: 否则第一次成功之后的请求直接走旧连接, 根本不会重新解析域名
	c.http.Transport.(*http.Transport).DisableKeepAlives = true
	if _, err := c.Do(t.Context(), getReq("http://steady.example.test/")); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	for i := 0; i < 5; i++ {
		_, err := c.Do(t.Context(), getReq("http://steady.example.test/"))
		if err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("第 %d 个: 持续的假 NXDOMAIN 期间应照常失败重试, 不该快速失败: %v", i, err)
		}
	}
	if c.dead.size() != 0 {
		t.Error("应答过的主机不该被记成不存在")
	}
	down.Store(false)
	if resp, err := c.Do(t.Context(), getReq("http://steady.example.test/")); err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("网络恢复后应立刻可用: %v", err)
	}
}

// 扫描目标自己的主机永远不进名单: 目标不可达该是使用者看得见的失败, 而不是被静默记住一分钟。
func TestScanTargetHostIsNeverMarkedDead(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), func(cfg *config.Config) {
		cfg.Targets = []string{"http://target.example.test/"}
		cfg.SeedURLs = []string{"http://seed.example.test/x"}
		cfg.AllowHosts = []string{"*.example.test"}
	})
	for _, h := range []string{"target.example.test", "seed.example.test"} {
		for i := 0; i < 2; i++ {
			if _, err := c.Do(t.Context(), getReq("http://"+h+"/")); errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("%s 是扫描目标/种子主机, 不该被快速失败", h)
			}
		}
		if got := dials.get(h); got != 6 {
			t.Errorf("%s 两个请求应各付满三次尝试, 共拨号 6 次, 实际 %d", h, got)
		}
	}
	if c.dead.size() != 0 {
		t.Error("目标主机不该进名单")
	}
}

// 应答名单满了就不再登记新的死域名: 认不出"谁应答过"的时候宁可退回原来的行为, 也不冒误杀存活主机的险。
func TestFullAnsweredSetDisablesDeadMarking(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)
	for i := 0; i < maxAnsweredHosts+5; i++ {
		c.answered.add(fmt.Sprintf("h%d.example.test", i))
	}
	if !c.answered.full.Load() {
		t.Fatal("测试前提不成立: 名单应已满")
	}
	for i := 0; i < 3; i++ {
		if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
			t.Fatal("名单满了不该再快速失败")
		}
	}
	if c.dead.size() != 0 {
		t.Error("名单满了不该登记死域名")
	}
}

// 记住不存在的域名: 之后对同一主机名的请求不再拨号, 直接以可区分的错误失败,
// 仍按"一次尝试、一次失败"记账, 与别的传输错误口径一致。
//
// 半开探测之后的口径: 记忆刚建立时允许一个探针 (第一个后来的请求再问一次, 只一次尝试),
// 之后钟不动 (注入的时钟) 的这一段里所有请求都直接失败。
// 宽限期之后的口径: 记上之前要两次完整的确认 (各付满三次尝试), 钟在两次之间走过 deadHostGrace。
func TestNoSuchHostIsRememberedAcrossRequests(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		// 拨号函数收到的主机名保留 URL 里的写法 (大小写、末尾点), 这里按 DNS 的口径比较
		if strings.EqualFold(strings.TrimSuffix(h, "."), "gone.example.test") {
			return nxdomain(h)
		}
		return nil
	}), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test")
	// 用掉刚建立记忆时允许的那个探针: 它是一次真实的单次尝试, 返回原始的 DNS 错误而不是快速失败
	_, probeErr := c.Do(t.Context(), getReq("http://gone.example.test/probe"))
	var pde *net.DNSError
	if !errors.As(probeErr, &pde) || !pde.IsNotFound || errors.Is(probeErr, ErrHostUnresolvable) {
		t.Fatalf("记忆刚建立时的第一个请求应是探针 (真实的单次尝试), 实际 %v", probeErr)
	}
	sent, failed := c.Sent(), c.Failures()

	// 换路径、换端口、换大小写、带末尾点: 都是同一个主机名
	for _, u := range []string{
		"http://gone.example.test/b?x=1",
		"http://gone.example.test:8080/c",
		"http://GONE.Example.Test/d",
		"http://gone.example.test./e",
	} {
		_, err := c.Do(t.Context(), getReq(u))
		if !errors.Is(err, ErrHostUnresolvable) {
			t.Errorf("%s 应当以 ErrHostUnresolvable 快速失败, 实际 %v", u, err)
		}
		var de *net.DNSError
		if !errors.As(err, &de) || !de.IsNotFound {
			t.Errorf("%s 的快速失败错误里仍应能取到 IsNotFound 的 DNSError: %v", u, err)
		}
	}
	if got := dials.get("gone.example.test"); got != 7 {
		t.Errorf("已记住的域名不该再拨号 (只有确认付的 2×3 次加 1 个探针), 总共拨号 %d 次", got)
	}
	if c.Sent() != sent+4 || c.Failures() != failed+4 {
		t.Errorf("每次快速失败记 1 次尝试 1 次失败, 实际 sent=%d(+%d) failures=%d(+%d)",
			c.Sent(), c.Sent()-sent, c.Failures(), c.Failures()-failed)
	}

	// 别的主机名不受牵连, 包括同一个父域下的兄弟主机
	resp, err := c.Do(t.Context(), getReq("http://live.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("存活主机不该受影响: %v", err)
	}
	if _, err := c.Do(t.Context(), getReq("http://other-gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("没被确认过的兄弟主机不该被快速失败: %v", err)
	}
	if dials.get("other-gone.example.test") != 1 {
		t.Errorf("兄弟主机应当照常拨号一次, 实际 %d", dials.get("other-gone.example.test"))
	}
}

// 快速失败仍占预算 (硬上限不能被绕开), 但不占限速令牌 —— 没有任何流量发出。
// 探针是一次真实的单次尝试, 同样只占 1 个预算单位 (它顶替的是本来就要被快速失败的那个请求)。
func TestFastFailKeepsBudgetCapAndSkipsRateLimit(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), func(cfg *config.Config) {
		cfg.RateLimit = 0 // 确认阶段不限速 (两次完整的确认共 6 次尝试, 按 5/秒的令牌要真等); 之后再换上限速器
	})
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test") // 真实尝试: 两个请求共 6 个单位, 之后被记住
	c.budget = c.Sent() + 2                     // 只剩 2 个单位: 探针 1 个, 紧接着的快速失败 1 个
	c.limiter = rate.NewLimiter(rate.Limit(5), 5)
	sent0 := c.Sent()

	_, err2 := c.Do(t.Context(), getReq("http://gone.example.test/2"))
	if errors.Is(err2, ErrHostUnresolvable) {
		t.Fatalf("记忆刚建立时的第一个请求是探针 (真实的单次尝试), 不该是快速失败: %v", err2)
	}
	if c.Sent() != sent0+1 {
		t.Fatalf("探针只占 1 个预算单位, 期望 sent=%d, 实际 %d", sent0+1, c.Sent())
	}
	// 把限速令牌花光: 之后再来一个真实尝试要等 200ms, 快速失败若也排队就会被看出来
	c.limiter.AllowN(time.Now(), 5)
	start := time.Now()
	_, err3 := c.Do(t.Context(), getReq("http://gone.example.test/3"))
	_, err4 := c.Do(t.Context(), getReq("http://gone.example.test/4"))
	elapsed := time.Since(start)

	if !errors.Is(err3, ErrHostUnresolvable) {
		t.Errorf("探针之后的请求应快速失败: %v", err3)
	}
	if !errors.Is(err4, ErrBudgetExhausted) {
		t.Errorf("预算用完后应报 ErrBudgetExhausted, 实际 %v", err4)
	}
	if c.Sent() != sent0+2 {
		t.Errorf("每次快速失败仍记 1 次尝试, 期望 sent=%d, 实际 %d", sent0+2, c.Sent())
	}
	if elapsed > 150*time.Millisecond {
		t.Errorf("快速失败不该排限速队列 (令牌已花光, 排队要 200ms), 两次调用耗时 %v", elapsed)
	}
}

// 连接被拒绝不是域名问题: 3 次尝试一次不少, 也不会被记成"不存在"。
func TestRefusedHostKeepsAllAttempts(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return refusedErr() }), nil)

	for round := 1; round <= 2; round++ {
		_, err := c.Do(t.Context(), getReq("http://refused.example.test/"))
		if err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("第 %d 轮应是普通的连接失败, 实际 %v", round, err)
		}
		if got := dials.get("refused.example.test"); got != 3*round {
			t.Errorf("第 %d 轮结束后累计应拨号 %d 次 (每轮 3 次尝试), 实际 %d", round, 3*round, got)
		}
	}
	if c.Sent() != 6 || c.Failures() != 6 {
		t.Errorf("记账应与改动前一致 sent=6 failures=6, 实际 sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// refusedErr 造一个 "connection refused" 错误, 形状与真实拨号失败一致。
func refusedErr() error {
	return &net.OpError{Op: "connect", Err: syscall.ECONNREFUSED}
}

// 临时性的、超时的 DNS 错误必须照旧重试: 它们不是"域名不存在"的定论。
// 哪怕同时带着 IsNotFound 也一样 —— 只要不是干净的定论, 就按老办法多试几次。
func TestTemporaryAndTimeoutDNSErrorsStillRetried(t *testing.T) {
	cases := map[string]func(host string) error{
		"临时错误": func(h string) error { return &net.DNSError{Err: "server misbehaving", Name: h, IsTemporary: true} },
		"超时":   func(h string) error { return &net.DNSError{Err: "i/o timeout", Name: h, IsTimeout: true} },
		"不存在但标了临时": func(h string) error {
			return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true, IsTemporary: true}
		},
		"不存在但标了超时": func(h string) error {
			return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true, IsTimeout: true}
		},
		"只有文字没有标志": func(h string) error { return errors.New("lookup " + h + ": no such host") },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var dials dialLog
			c := newDeadHostClient(t, failingDial(&dials, "", mk), nil)
			_, err := c.Do(t.Context(), getReq("http://flaky.example.test/"))
			if err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("应是普通失败, 实际 %v", err)
			}
			if got := dials.get("flaky.example.test"); got != 3 {
				t.Errorf("应保持 3 次尝试, 实际拨号 %d 次", got)
			}
			// 也不能被记住: 再来一次仍然拨号
			_, _ = c.Do(t.Context(), getReq("http://flaky.example.test/again"))
			if got := dials.get("flaky.example.test"); got != 6 {
				t.Errorf("不是定论就不该被记住, 第二轮后累计应拨号 6 次, 实际 %d", got)
			}
			if c.Sent() != 6 || c.Failures() != 6 {
				t.Errorf("记账应与改动前一致 sent=6 failures=6, 实际 sent=%d failures=%d", c.Sent(), c.Failures())
			}
		})
	}
}

// 会重置连接的 WAF、握手失败的 TLS: 一律照旧, 每次尝试都真的发出去,
// 连续失败再多也不会被"熔断" —— 熔断会让被 WAF 重置的存活主机静默地整个丢掉。
func TestResetAndTLSFailuresNeverTripABreaker(t *testing.T) {
	// 接受连接后立刻关掉
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var resets atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			resets.Add(1)
			_ = conn.Close()
		}
	}()

	// 要求客户端证书的 TLS 服务: 我们不带证书, 握手被拒
	var tlsAccepts atomic.Int64
	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsSrv.Listener = &countingListener{Listener: tlsSrv.Listener, n: &tlsAccepts}
	tlsSrv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	tlsSrv.Config.ErrorLog = log.New(io.Discard, "", 0) // 握手被拒是预期内的, 不要刷屏
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	live := liveServer(t)
	var dials dialLog
	c := newDeadHostClient(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		dials.hit(host)
		target := live.Listener.Addr().String()
		switch host {
		case "reset.example.test":
			target = ln.Addr().String()
		case "tls.example.test":
			target = tlsSrv.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}, nil)

	const rounds = 6
	var wg sync.WaitGroup
	for i := 0; i < rounds; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := c.Do(t.Context(), getReq("http://reset.example.test/")); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Errorf("被重置的主机应是普通失败, 实际 %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := c.Do(t.Context(), getReq("https://tls.example.test/")); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Errorf("TLS 握手失败应是普通失败, 实际 %v", err)
			}
		}()
	}
	wg.Wait()

	if got := dials.get("reset.example.test"); got != rounds*3 {
		t.Errorf("被重置的主机应每次尝试都拨号: 期望 %d, 实际 %d", rounds*3, got)
	}
	if got := dials.get("tls.example.test"); got != rounds*3 {
		t.Errorf("TLS 失败的主机应每次尝试都拨号: 期望 %d, 实际 %d", rounds*3, got)
	}
	if resets.Load() != int64(rounds*3) || tlsAccepts.Load() != int64(rounds*3) {
		t.Errorf("服务端应收到 %d 个连接, 实际 reset=%d tls=%d", rounds*3, resets.Load(), tlsAccepts.Load())
	}
	// 连续失败之后, 存活主机照常
	resp, err := c.Do(t.Context(), getReq("http://live.example.test/"))
	if err != nil || !strings.Contains(resp.Text(), "live") {
		t.Errorf("存活主机应照常访问: %v", err)
	}
	if c.Failures() != int64(rounds*2*3) {
		t.Errorf("失败数应是 %d, 实际 %d", rounds*2*3, c.Failures())
	}
}

// countingListener 数被 Accept 的连接。
type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// fakeDNSServer 在本机起一个只会回 NXDOMAIN / SERVFAIL 的 UDP DNS 服务, 返回它的地址。
// 查询名以 "servfail." 开头的回 SERVFAIL, 其余回 NXDOMAIN; queries 数收到的查询包。
func fakeDNSServer(t *testing.T, queries *atomic.Int64) string {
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
			rcode := byte(3) // NXDOMAIN
			if strings.HasPrefix(string(buf[13:end]), "servfail") {
				rcode = 2 // SERVFAIL
			}
			resp[2] = 0x81                             // QR=1, RD=1
			resp[3] = 0x80 | rcode                     // RA=1 + RCODE
			copy(resp[6:12], []byte{0, 0, 0, 0, 0, 0}) // 答案/权威/附加记录数清零
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String()
}

// 用 Go 自带解析器对着一个真的会回 NXDOMAIN 的 DNS 服务走一遍整条链路,
// 证明分类认的是真实解析器给出的错误, 不是测试里自己捏的 DNSError:
//   - NXDOMAIN: 每次照旧三次解析; 确认跨过宽限期、被记上之后, 第一个请求是探针 (只解析一次), 再之后
//     同一个探测间隔内的同名请求不再产生任何 DNS 查询
//   - SERVFAIL: 是临时性错误, 3 次尝试照旧
func TestRealResolverNXDOMAINIsConfirmedThenFastFailed(t *testing.T) {
	var queries atomic.Int64
	dnsAddr := fakeDNSServer(t, &queries)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
	}}
	dialer := &net.Dialer{Resolver: resolver}
	c := newDeadHostClient(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}, nil)
	clk := simulate(c)

	// 一次完整解析要发几个查询随本机 DNS 配置而异 (A/AAAA、搜索域), 先量出来再按倍数断言
	perLookup := func(host string) int64 {
		queries.Store(0)
		_, _ = resolver.LookupHost(t.Context(), host)
		return queries.Load()
	}
	nx, sf := perLookup("gone.example.test"), perLookup("servfail.example.test")
	if nx == 0 || sf == 0 {
		t.Fatalf("假 DNS 没收到查询, 测试前提不成立: nx=%d sf=%d", nx, sf)
	}

	queries.Store(0)
	_, err := c.Do(t.Context(), getReq("http://gone.example.test/a"))
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || de.IsTimeout || de.IsTemporary {
		t.Fatalf("真实解析器的 NXDOMAIN 应表现为干净的 IsNotFound: %v", err)
	}
	if got := queries.Load(); got != 3*nx {
		t.Errorf("第一次要付满三次解析 (%d 个查询, 跟改动之前一样), 实际发了 %d 个", 3*nx, got)
	}
	// 宽限期内的第二个请求: 与第一次一样付满三次解析 (这一串确认还没跨过宽限期, 不快速失败)
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/a2"))
	if errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("宽限期内不该快速失败: %v", err)
	}
	if got := queries.Load(); got != 6*nx {
		t.Errorf("宽限期内的请求应照旧三次解析: 累计应为 %d 个查询, 实际 %d", 6*nx, got)
	}
	// 跨过宽限期的确认才把它记上; 之后第一个请求是探针: 只解析一次 (不做退避重试), 仍是干净的 NXDOMAIN 就续期
	clk.Advance(deadHostGrace)
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/a3"))
	if errors.Is(err, ErrHostUnresolvable) || !c.dead.has("gone.example.test") {
		t.Fatalf("跨过宽限期的确认应付满三次解析并把它记上: dead=%v err=%v", c.dead.has("gone.example.test"), err)
	}
	if got := queries.Load(); got != 9*nx {
		t.Errorf("跨过宽限期的确认应是三次解析: 累计应为 %d 个查询, 实际 %d", 9*nx, got)
	}
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/b"))
	if errors.Is(err, ErrHostUnresolvable) || !errors.As(err, &de) || !de.IsNotFound {
		t.Errorf("探针应是一次真实的解析并拿到干净的 NXDOMAIN: %v", err)
	}
	if got := queries.Load(); got != 10*nx {
		t.Errorf("探针只解析一次: 累计应为 %d 个查询, 实际 %d", 10*nx, got)
	}
	_, err = c.Do(t.Context(), getReq("http://gone.example.test/c"))
	if !errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("探测间隔内的同名请求应快速失败: %v", err)
	}
	if got := queries.Load(); got != 10*nx {
		t.Errorf("快速失败不该再产生 DNS 查询, 累计 %d 个 (应为 %d)", got, 10*nx)
	}

	queries.Store(0)
	_, err = c.Do(t.Context(), getReq("http://servfail.example.test/a"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("SERVFAIL 应是普通失败: %v", err)
	}
	if got := queries.Load(); got != 3*sf {
		t.Errorf("SERVFAIL 是临时性错误, 应照旧 3 次解析 (%d 个查询), 实际 %d 个", 3*sf, got)
	}
}
