package httpx

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// noSuchHost 只认"域名确定不存在": DNSError 且 IsNotFound, 不带 IsTimeout / IsTemporary。
// 其余一律不是定论, 按老办法重试 —— 尤其不能靠错误文字猜。
func TestNoSuchHostClassification(t *testing.T) {
	wrap := func(err error) error {
		// 与 http.Client 实际返回的层次一致: url.Error -> net.OpError -> DNSError
		return &url.Error{Op: "Get", URL: "http://x.test/", Err: &net.OpError{Op: "dial", Net: "tcp", Err: err}}
	}
	cases := []struct {
		name     string
		err      error
		wantOK   bool
		wantName string
	}{
		{"nil", nil, false, ""},
		{"NXDOMAIN", wrap(&net.DNSError{Err: "no such host", Name: "Gone.Example.TEST.", IsNotFound: true}), true, "gone.example.test"},
		{"NXDOMAIN 没带主机名仍是定论", wrap(&net.DNSError{Err: "no such host", IsNotFound: true}), true, ""},
		{"NXDOMAIN 裸错误", &net.DNSError{Err: "no such host", Name: "a.test", IsNotFound: true}, true, "a.test"},
		{"NXDOMAIN 被 fmt.Errorf 再包一层", fmt.Errorf("抓取失败: %w", wrap(&net.DNSError{Name: "a.test", IsNotFound: true})), true, "a.test"},
		{"不存在但标了超时", wrap(&net.DNSError{Name: "a.test", IsNotFound: true, IsTimeout: true}), false, ""},
		{"不存在但标了临时", wrap(&net.DNSError{Name: "a.test", IsNotFound: true, IsTemporary: true}), false, ""},
		{"临时错误", wrap(&net.DNSError{Err: "server misbehaving", Name: "a.test", IsTemporary: true}), false, ""},
		{"DNS 超时", wrap(&net.DNSError{Err: "i/o timeout", Name: "a.test", IsTimeout: true}), false, ""},
		{"DNSError 什么标志都没有", wrap(&net.DNSError{Err: "no such host", Name: "a.test"}), false, ""},
		{"只有文字的 no such host", errors.New("lookup a.test: no such host"), false, ""},
		{"ECONNREFUSED", wrap(syscall.ECONNREFUSED), false, ""},
		{"连接被重置", wrap(syscall.ECONNRESET), false, ""},
		{"EOF", wrap(io.EOF), false, ""},
		{"TLS 记录头错误", wrap(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), false, ""},
		{"证书校验错误", wrap(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), false, ""},
		{"拨号超时", wrap(&net.OpError{Op: "dial", Err: timeoutErr{}}), false, ""},
	}
	for _, tc := range cases {
		name, ok := noSuchHost(tc.err)
		if ok != tc.wantOK || name != tc.wantName {
			t.Errorf("%s: 得到 (%q, %v), 期望 (%q, %v)", tc.name, name, ok, tc.wantName, tc.wantOK)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var _ net.Error = timeoutErr{}

// 已确认不存在的域名集合必须有界: 满了就不再登记新的 (不淘汰旧的),
// 超出的域名只是失去"后续请求直接失败"这一层加速, 内存始终有界。
func TestDeadHostSetIsBounded(t *testing.T) {
	var d deadHosts
	if d.has("a.test") {
		t.Fatal("空集合不该命中")
	}
	for i := 0; i < maxDeadHosts+500; i++ {
		d.add(fmt.Sprintf("h%d.example.test", i))
	}
	if n := d.size(); n != maxDeadHosts {
		t.Fatalf("集合大小应封顶在 %d, 实际 %d", maxDeadHosts, n)
	}
	if !d.has("h0.example.test") || !d.has(fmt.Sprintf("h%d.example.test", maxDeadHosts-1)) {
		t.Error("满之前登记的域名应保留")
	}
	if d.has(fmt.Sprintf("h%d.example.test", maxDeadHosts)) {
		t.Error("满之后的域名不该被登记")
	}
	// 重复登记已有的不改变大小
	d.add("h1.example.test")
	if n := d.size(); n != maxDeadHosts {
		t.Errorf("重复登记后大小应不变, 实际 %d", n)
	}
}

// fakeClock 是可以手动拨动的时钟, 让"到期"的断言不用真等。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_700_000_000, 0)} }

// 记忆是有期限的: 假的 NXDOMAIN (网络抖动、DNS 不可达时在 Windows 上很常见)
// 不能把存活主机在整轮扫描里一直丢掉, 到期后要重新给它一次机会。
func TestDeadHostEntriesExpire(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	d.add("a.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("a.example.test") {
		t.Error("有效期内应命中")
	}
	clk.Advance(2 * time.Second)
	if d.has("a.example.test") {
		t.Error("过期后不该再命中")
	}
	if d.size() != 0 {
		t.Errorf("过期条目应被清掉, 集合大小 %d", d.size())
	}

	// 重新确认会刷新有效期
	d.add("b.example.test")
	clk.Advance(deadHostTTL - time.Second)
	d.add("b.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("b.example.test") {
		t.Error("重新登记应刷新有效期")
	}
}

// 集合满了之后, 已过期的条目要让位给新的, 否则老条目会把名额永久占住。
func TestDeadHostFullSetEvictsOnlyExpired(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxDeadHosts; i++ {
		d.add(fmt.Sprintf("old%d.example.test", i))
	}
	d.add("fresh.example.test")
	if d.has("fresh.example.test") {
		t.Fatal("集合满且没有过期条目时, 新域名不该挤掉旧的")
	}
	clk.Advance(deadHostTTL + time.Second)
	d.add("fresh.example.test")
	if !d.has("fresh.example.test") {
		t.Error("旧条目过期后, 新域名应能登记")
	}
	if n := d.size(); n != 1 {
		t.Errorf("过期条目应在登记时清掉, 集合大小应为 1, 实际 %d", n)
	}
}

// 多个协程同时登记和查询: 不能崩 (并发写 map 会直接 fatal), 也不能超出上限。
func TestDeadHostSetConcurrentUse(t *testing.T) {
	var d deadHosts
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				h := fmt.Sprintf("g%d-%d.example.test", g, i)
				d.add(h)
				_ = d.has(h)
				_ = d.has("nope.example.test")
			}
		}()
	}
	wg.Wait()
	if n := d.size(); n != maxDeadHosts {
		t.Errorf("16×500 个不同域名并发登记后应恰好封顶在 %d, 实际 %d", maxDeadHosts, n)
	}
}

// 空集合的查询走无锁快路径, 不能因为多了这道检查拖慢没有死域名的常规扫描。
func TestDeadHostEmptySetIsCheap(t *testing.T) {
	var d deadHosts
	allocs := testing.AllocsPerRun(1000, func() { _ = d.has("a.example.test") })
	if allocs != 0 {
		t.Errorf("空集合查询不该有分配, 实际 %v", allocs)
	}
	start := time.Now()
	for i := 0; i < 1_000_000; i++ {
		_ = d.has("a.example.test")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("100 万次空集合查询耗时 %v, 快路径失效了", el)
	}
}

func TestNormHost(t *testing.T) {
	for in, want := range map[string]string{
		"Gone.Example.TEST":  "gone.example.test",
		"gone.example.test.": "gone.example.test",
		"":                   "",
		".":                  "",
	} {
		if got := normHost(in); got != want {
			t.Errorf("normHost(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// requestHost 从请求地址里取规范化的主机名; 解析不了就没有主机名, 走原来的路径。
func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"http://Gone.Example.test:8080/a?b=1": "gone.example.test",
		"https://gone.example.test./":         "gone.example.test",
		"http://[::1]:80/":                    "::1",
		"://bad":                              "",
		"":                                    "",
	} {
		if got := requestHost(in); got != want {
			t.Errorf("requestHost(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 假的 NXDOMAIN 造成的空窗由探针收窄: 网络恢复之后, 第一个到了探测时间的请求就把主机捡回来,
// 不必等记忆到期。(刚建立记忆时允许立刻探一次, 所以恢复得恰好在确认之后的情形也马上能用。)
func TestDeadHostRecoversAtTheProbeNotAtTTLExpiry(t *testing.T) {
	live := liveServer(t)
	var dials dialLog
	var down atomic.Bool
	down.Store(true)
	c := newDeadHostClient(t, failingDial(&dials, live.Listener.Addr().String(), func(h string) error {
		if down.Load() {
			return nxdomain(h)
		}
		return nil
	}), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "blip.example.test") // 网络抖动期间: 两次完整的确认, 跨过宽限期被记上
	// 抖动过去了, 记忆离到期还很远 (钟一秒都没走): 第一个后来的请求就是探针, 捡回主机
	down.Store(false)
	resp, err := c.Do(t.Context(), getReq("http://blip.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("恢复后的第一个请求 (探针) 应成功: %v", err)
	}
	if c.dead.size() != 0 {
		t.Error("探针应答之后记忆应被忘掉")
	}
	if !c.answered.has("blip.example.test") {
		t.Error("探针应答之后应记为应答过的主机")
	}
	if got := dials.get("blip.example.test"); got != 7 {
		t.Errorf("整个过程应拨号 7 次 (两次确认各 3 次失败 + 探针 1 次), 实际 %d", got)
	}
}

// 到期后确认它确实还不存在: 跟第一次一样付满三次尝试 (退避重试照旧), 而且宽限期重新计:
// 要再有两次跨过宽限期的完整确认才重新记住。
func TestDeadHostReconfirmationRetriesLikeTheFirstTime(t *testing.T) {
	var dials dialLog
	c := newDeadHostClient(t, failingDial(&dials, "", func(h string) error { return nxdomain(h) }), nil)
	clk := simulate(c)

	confirmDead(t, c, clk, "gone.example.test")
	clk.Advance(deadHostTTL + time.Second)
	_, err := c.Do(t.Context(), getReq("http://gone.example.test/"))
	if errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("到期后应重新去问一次, 而不是仍快速失败: %v", err)
	}
	if c.Sent() != 9 || c.Failures() != 9 || dials.get("gone.example.test") != 9 {
		t.Errorf("重新确认应跟第一次一样花 3 次尝试: sent=%d failures=%d dials=%d", c.Sent(), c.Failures(), dials.get("gone.example.test"))
	}
	if c.dead.has("gone.example.test") {
		t.Error("到期后的第一次确认只是嫌疑 (宽限期重新计), 不该立刻又被记上")
	}
	// 再一次跨过宽限期的完整确认: 重新被记住。之后第一个请求是探针 (一次尝试), 再之后快速失败、不再拨号
	clk.Advance(deadHostGrace)
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("宽限期内的确认仍是完整的真实请求: %v", err)
	}
	if !c.dead.has("gone.example.test") {
		t.Fatal("重新确认跨过宽限期之后应再次被记住")
	}
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("重新确认之后的第一个请求应是探针: %v", err)
	}
	if _, err := c.Do(t.Context(), getReq("http://gone.example.test/")); !errors.Is(err, ErrHostUnresolvable) {
		t.Errorf("重新确认之后应再次被记住: %v", err)
	}
	if got := dials.get("gone.example.test"); got != 13 {
		t.Errorf("被记住之后不该再拨号 (9 次确认 + 3 次重新确认 + 1 个探针), 累计 %d 次", got)
	}
}
