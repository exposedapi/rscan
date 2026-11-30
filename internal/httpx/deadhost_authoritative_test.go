package httpx

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// "扫描目标自己的主机" (起始目标 + 种子) 永远不进"域名不存在"的记忆。这一组测试守着它的边界:
// 只登记作用域内的主机、数量有硬上限、New 之后还能追加 (通配符扫描探活出来的主机)。

// MarkAuthoritative 只登记作用域内的地址: 作用域外的请求在传输层之前就被拒了, 登记没有意义, 还白占名额。
func TestMarkAuthoritativeKeepsOnlyInScopeHosts(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil) // 授权 *.example.test 和目标本身
	c.MarkAuthoritative(
		"http://a.example.test/x?y=1",
		"https://B.Example.Test:8443/z", // 大小写、端口不影响主机名
		"http://evil.other.com/y",       // 作用域外
		"ftp://c.example.test/",         // 不是 http/https
		"::not a url::",                 // 解析不了
		"",
	)
	for _, h := range []string{"a.example.test", "b.example.test"} {
		if !c.authoritative.has(h) {
			t.Errorf("作用域内的种子主机 %s 应被登记", h)
		}
	}
	for _, h := range []string{"evil.other.com", "c.example.test", ""} {
		if c.authoritative.has(h) {
			t.Errorf("%q 不该被登记", h)
		}
	}
	// New 时登记的起始目标本身也在
	if !c.authoritative.has("target.example.test") {
		t.Error("起始目标的主机应在 New 时登记")
	}
	if n := c.authoritative.size(); n != 3 {
		t.Errorf("应恰好登记 目标 + 2 个种子主机 = 3 个, 实际 %d", n)
	}
}

// New 时的种子同样只登记作用域内的、且有硬上限: 一百万条种子 URL 以前会白占 53 MiB。
func TestNewBoundsAuthoritativeSetAndSkipsOutOfScopeSeeds(t *testing.T) {
	seeds := make([]string, 0, 3*maxAuthoritativeHosts+100)
	for i := 0; i < 3*maxAuthoritativeHosts; i++ {
		seeds = append(seeds, fmt.Sprintf("http://h%d.example.test/p", i))
	}
	for i := 0; i < 100; i++ {
		seeds = append(seeds, fmt.Sprintf("http://out%d.other.com/p", i)) // 作用域外, 排在后面
	}
	c := newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.AllowHosts = []string{"*.example.test"}
		cfg.SeedURLs = seeds
	})

	if n := c.authoritative.size(); n != maxAuthoritativeHosts {
		t.Fatalf("登记数应封顶在 %d, 实际 %d", maxAuthoritativeHosts, n)
	}
	if !c.authoritative.full.Load() {
		t.Error("满了应标记 full")
	}
	if c.authoritative.has("out0.other.com") {
		t.Error("作用域外的主机不该被登记")
	}
	// 起始目标先登记, 不会因为种子多而被挤掉
	if !c.authoritative.has("target.example.test") {
		t.Error("起始目标应始终受保护")
	}
	// 满了之后继续追加: 不报错、不增长
	c.MarkAuthoritative("http://late.example.test/")
	if c.authoritative.has("late.example.test") || c.authoritative.size() != maxAuthoritativeHosts {
		t.Error("满了之后再追加的主机只是不受保护, 集合不再增长")
	}
	// 满了之后不必再解析剩下的种子 (种子表可能有几十万条): 一次分配都不该有
	late := []string{"http://late1.example.test/", "http://late2.example.test/", "http://late3.example.test/"}
	if allocs := testing.AllocsPerRun(20, func() { c.MarkAuthoritative(late...) }); allocs != 0 {
		t.Errorf("名单满了之后 MarkAuthoritative 应直接返回, 不该再解析 URL, 实际每次 %v 次分配", allocs)
	}
}

// 超出上限的种子主机不受"永不登记"保护, 但也不比 BEFORE 差: 探针照样把假 NXDOMAIN 之后恢复的主机捡回来。
func TestSeedHostBeyondTheCapStillRecoversByProbe(t *testing.T) {
	const host = "extra.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	for i := 0; i < maxAuthoritativeHosts; i++ {
		c.authoritative.add(fmt.Sprintf("fill%d.example.test", i))
	}
	c.MarkAuthoritative("http://" + host + "/") // 满了: 登记不上, 也不报错
	if c.authoritative.has(host) {
		t.Fatal("测试前提不成立: 名单应已满、该主机不受保护")
	}

	ok, fail := doLoop(c, host, 200)
	if ok < 199 || fail > 1 || rt.totalCalls() > 202 {
		t.Errorf("不受保护的种子主机也应追平 BEFORE (ok=199 fail=1 共 202 次尝试), 实际 ok=%d fail=%d rtCalls=%d", ok, fail, rt.totalCalls())
	}
}

// 并发追加和并发请求互不干扰 (追加发生在扫描启动阶段, 但方法本身必须并发安全)。
func TestMarkAuthoritativeIsConcurrencySafe(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2*maxAuthoritativeHosts/8; i++ {
				c.MarkAuthoritative(fmt.Sprintf("http://g%d-%d.example.test/", g, i))
				_ = c.authoritative.has("target.example.test")
			}
		}()
	}
	wg.Wait()
	if n := c.authoritative.size(); n != maxAuthoritativeHosts {
		t.Errorf("并发追加 %d 个不同主机后应恰好封顶在 %d, 实际 %d", 2*maxAuthoritativeHosts, maxAuthoritativeHosts, n)
	}
}

// hostSet 的容量: 零值默认 maxAnsweredHosts; 设了 limit 就按 limit 封顶, 满了不再登记也不报错。
func TestHostSetCapacity(t *testing.T) {
	var def hostSet
	if def.capacity() != maxAnsweredHosts {
		t.Errorf("零值容量应是 %d, 实际 %d", maxAnsweredHosts, def.capacity())
	}
	small := hostSet{limit: 3}
	for i := 0; i < 5; i++ {
		small.add(fmt.Sprintf("h%d.example.test", i))
	}
	if small.size() != 3 || !small.full.Load() {
		t.Errorf("limit=3 应封顶在 3 且标记 full: size=%d full=%v", small.size(), small.full.Load())
	}
	if !small.has("h0.example.test") || small.has("h4.example.test") {
		t.Error("满之前登记的保留, 满之后的不登记")
	}
	if !small.add("h1.example.test") {
		t.Error("重复登记已有的应返回 true")
	}
}

// 目标名单满了 (超过 maxAuthoritativeHosts 个主机) 就认不出"谁是扫描目标": 这时不再登记任何死域名,
// 退回改动之前的行为 (每个请求照常付满三次尝试, 什么都不记), 与应答名单满了的处理一致。
// --url-file 模式下每个主机都是目标, 超过 4096 个主机之后第 4097 个起若仍享受"登记死域名"的待遇,
// 就失去了"目标永不被记成不存在"的保证 —— 那是 BEFORE 和 V4 都有的, 不能因为给名单设了界就丢掉。
func TestFullAuthoritativeSetDisablesDeadMarking(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	clk := simulate(c)
	for i := 0; i < maxAuthoritativeHosts+5; i++ {
		c.authoritative.add(fmt.Sprintf("fill%d.example.test", i))
	}
	if !c.authoritative.full.Load() {
		t.Fatal("测试前提不成立: 目标名单应已满")
	}

	for i := 0; i < 4; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+host+"/x")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("第 %d 个请求: 名单满了不该快速失败, 实际 %v", i, err)
		}
		clk.Advance(deadHostGrace) // 每次确认的跨度都够宽限期了: 若没有名单满的保护, 第二次就记上
	}
	if c.dead.size() != 0 {
		t.Error("目标名单满了不该登记死域名")
	}
	if got := rt.count(host); got != 12 {
		t.Errorf("4 个请求应各付满三次尝试共 12 次 (与 BEFORE 一致), 实际 %d", got)
	}
}

// 评审的夹具: 4096 个填充目标 + 第 4097 个目标 late-target (从没应答过), 从第一次接触起 5 秒的干净 NXDOMAIN
// 中断, 一个工作协程闭环排空 300 个 URL。BEFORE 与 V4 都不会把目标记成不存在, 所以只丢中断期间的那几个
// (BEFORE: 292/300); 给名单设了界之后第 4097 个目标不再受保护, 宽限期一过被记成不存在, 队列整条丢掉 (ok 接近 0)。
// 名单满了就整个停用死域名记忆之后, 与 BEFORE 逐项相等。
// (评审用 2 秒中断: BEFORE 297/300, 设界之后 0/300; 这里取 5 秒, 因为宽限期本身已经盖住 3 秒以内的中断,
// 要把"名单满了"这一条单独测出来, 中断得长过宽限期。)
func TestTargetBeyondTheAuthoritativeCapStaysLikeBeforeInAClosedLoop(t *testing.T) {
	const (
		host   = "late-target.example.test"
		n      = 300
		outage = 5 * time.Second
	)
	var clk *fakeClock
	var start time.Time
	c, _ := newScriptedClient(t, func(h string, k int) error {
		if h == host && clk.Now().Sub(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, func(cfg *config.Config) {
		for i := 0; i < maxAuthoritativeHosts; i++ {
			cfg.Targets = append(cfg.Targets, fmt.Sprintf("http://fill%d.example.test/", i))
		}
		cfg.Targets = append(cfg.Targets, "http://"+host+"/") // 第 4097 个主机 (New 里还有默认的 target.example.test)
	})
	clk = simulate(c)
	start = clk.Now()
	if !c.authoritative.full.Load() || c.authoritative.has(host) {
		t.Fatal("测试前提不成立: 目标名单应已满、late-target 没登记上")
	}

	ok, markedAt := drainQueue(t, c, clk, start, host, n)
	wantOK, _ := beforeClosedLoop(outage, n)
	if ok != wantOK {
		t.Errorf("应与 BEFORE 逐项相等 (%d/%d), 实际 %d/%d", wantOK, n, ok, n)
	}
	if markedAt >= 0 || c.dead.size() != 0 {
		t.Errorf("名单满了之后目标不该被记成不存在 (第 %v 时记上了)", markedAt)
	}
}
