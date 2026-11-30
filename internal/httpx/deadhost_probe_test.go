package httpx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 半开探测的机制测试: 记住"域名不存在"之后, 大多数请求直接失败, 每隔 deadHostProbeGap 放一个请求
// 出去当探针; 探针只发一次尝试、不做退避, 结果决定记忆的去留。
// 钟一律是注入的假时钟, 退避的等待也是注入的 (只让钟走过同样长的时间, 不真等), 整组测试不靠真等。
// 记成"不存在"要先跨过宽限期 (见 deadHostGrace): 这里用 confirmDead 把这段前奏走完 (两次完整的确认)。

// funcRT 让测试用一个函数充当传输层。
type funcRT func(r *http.Request) (*http.Response, error)

func (f funcRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const probeHost = "gone.example.test"

// simulate 把注入的钟和退避的等待接在一起: 退避不真等, 只让钟走过同样长的时间 (一个付满三次尝试的
// 失败请求在钟上走 0.2 + 0.4 = 0.6 秒, 与真实的一致)。之后钟只在退避和测试自己拨动时走。
func simulate(c *Client) *fakeClock {
	clk := newFakeClock()
	c.dead.now = clk.Now
	c.sleep = func(ctx context.Context, d time.Duration) error {
		clk.Advance(d)
		return ctx.Err()
	}
	return clk
}

// confirmDead 让 host 被记成"不存在": 两次完整的确认 (各付满三次尝试), 钟在两次之间走过宽限期。
// 宽限期内的请求与改动之前一样: 真实的失败、不快速失败; 跨过宽限期的那次确认才把它记上。
func confirmDead(t *testing.T, c *Client, clk *fakeClock, host string) {
	t.Helper()
	for i := 0; i < 2; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+host+"/confirm")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("测试前提不成立: 确认请求应是付满三次尝试的真实失败, 实际 %v", err)
		}
		if i == 0 {
			if c.dead.has(host) || !isSuspect(&c.dead, host) {
				t.Fatalf("测试前提不成立: 第一次确认之后应只是嫌疑, 不该已被记上")
			}
			clk.Advance(deadHostGrace)
		}
	}
	if !c.dead.has(host) {
		t.Fatalf("测试前提不成立: 跨过宽限期的第二次确认之后 %s 应已被记成不存在", host)
	}
}

// isSuspect 报告 host 现在有没有嫌疑记录 (宽限期内的确认)。
func isSuspect(d *deadHosts, host string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.sm[host]
	return ok
}

// markedClient 造一个已经把 probeHost 记成"不存在"的客户端: 注入的钟冻结在返回的 fakeClock 上,
// 传输层按 down 决定答干净的 NXDOMAIN 还是应答 200。返回时记忆刚建立, 允许立刻发一个探针;
// 此前为确认付出的尝试数是 rt.count(probeHost) (调用方自己取基数)。
func markedClient(t *testing.T) (*Client, *scriptedRT, *fakeClock, *atomic.Bool) {
	t.Helper()
	down := &atomic.Bool{}
	down.Store(true)
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == probeHost && down.Load() {
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk := simulate(c)
	confirmDead(t, c, clk, probeHost)
	if rt.count(probeHost) != 6 || c.dead.suspectSize() != 0 {
		t.Fatalf("测试前提不成立: 应已付满两个请求的三次尝试并记住, calls=%d", rt.count(probeHost))
	}
	return c, rt, clk, down
}

func isCleanNXDOMAIN(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound && !de.IsTimeout && !de.IsTemporary
}

// 记忆刚建立时第一个后来的请求就是探针: 一次真实的单次尝试 (不做退避重试), 返回原始的 DNS 错误,
// 占 1 个预算单位; 探针之后同一个探测间隔内的请求全部直接失败、不发任何尝试; 间隔一到又是下一个探针。
func TestFirstRequestAfterConfirmationIsTheProbe(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	base := rt.count(probeHost)
	sent0, fail0 := c.Sent(), c.Failures()

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("探针应是一次真实尝试并拿到干净的 NXDOMAIN, 实际 %v", err)
	}
	if rt.count(probeHost) != base+1 {
		t.Fatalf("探针只发一次尝试 (不做退避重试), 累计应 %d 次, 实际 %d", base+1, rt.count(probeHost))
	}
	if c.Sent() != sent0+1 || c.Failures() != fail0+1 {
		t.Errorf("探针占 1 个预算单位、记 1 次失败: sent %d->%d failures %d->%d", sent0, c.Sent(), fail0, c.Failures())
	}

	for i := 0; i < 20; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/ff")); !errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("探测间隔内应直接失败, 实际 %v", err)
		}
	}
	if rt.count(probeHost) != base+1 {
		t.Errorf("直接失败不该发任何尝试, 累计 %d (应为 %d)", rt.count(probeHost), base+1)
	}
	if c.Sent() != sent0+21 {
		t.Errorf("每个直接失败仍占 1 个预算单位, 期望 %d, 实际 %d", sent0+21, c.Sent())
	}

	clk.Advance(deadHostProbeGap - time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/early")); !errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("差 1 毫秒到探测间隔时仍应直接失败, 实际 %v", err)
	}
	clk.Advance(time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/next")); errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("到了探测间隔的第一个请求应是探针, 实际 %v", err)
	}
	if rt.count(probeHost) != base+2 {
		t.Errorf("第二个探针之后累计应 %d 次, 实际 %d", base+2, rt.count(probeHost))
	}
}

// 探针的节奏: 一秒里每 10 毫秒一个请求, 真实发出的尝试只有"每个探测间隔一个" (约 10 个), 不是 100 个。
func TestProbesArePacedByTheProbeGap(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	_, _ = c.Do(t.Context(), getReq("http://"+probeHost+"/burn")) // 用掉刚建立时允许的那个探针
	base := rt.count(probeHost)

	const step = 10 * time.Millisecond
	steps := int(time.Second / step)
	for i := 0; i < steps; i++ {
		clk.Advance(step)
		_, _ = c.Do(t.Context(), getReq("http://"+probeHost+"/x"))
	}
	probes := rt.count(probeHost) - base
	want := int(time.Second / deadHostProbeGap)
	if probes < want-1 || probes > want+1 {
		t.Errorf("一秒里应约 %d 个探针, 实际 %d (请求 %d 个)", want, probes, steps)
	}
}

// 探针拿到应答: 忘掉记忆、记为应答过的主机。之后哪怕又来一阵假 NXDOMAIN, 也不会再被记成不存在
// (应答过的主机永远走完整的重试, 跟改动之前一样)。
func TestProbeSuccessForgetsMemoryAndMarksAnswered(t *testing.T) {
	t.Parallel()
	c, rt, _, down := markedClient(t)
	base := rt.count(probeHost)
	down.Store(false)

	resp, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("恢复之后的探针应成功并把响应交给调用方: %v", err)
	}
	if c.dead.size() != 0 || !c.answered.has(probeHost) {
		t.Fatalf("探针应答之后应忘掉记忆并记为应答过: dead=%d answered=%v", c.dead.size(), c.answered.has(probeHost))
	}
	if rt.count(probeHost) != base+1 {
		t.Errorf("探针成功只发一次尝试, 累计应 %d 次, 实际 %d", base+1, rt.count(probeHost))
	}

	// 又一阵持续的假 NXDOMAIN: 每个请求照常付满三次尝试, 不会被快速失败, 也不会再被记住
	down.Store(true)
	for i := 0; i < 2; i++ {
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/again")); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("应答过的主机遇到假 NXDOMAIN 应照常重试并失败, 实际 %v", err)
		}
	}
	if rt.count(probeHost) != base+1+6 || c.dead.size() != 0 {
		t.Errorf("应答过的主机应每个请求付满三次尝试且不被记住: calls=%d dead=%d", rt.count(probeHost), c.dead.size())
	}
}

// 探针再次拿到干净的 NXDOMAIN: 记忆续期。一直有请求过来的死域名不会因为有效期 (60 秒) 到了就被忘掉再重新
// 付满三次确认 —— 只要还有人问, 每个探针都把它续上 (每次只花一次尝试)。
func TestProbeNXDOMAINRefreshesTheMemory(t *testing.T) {
	t.Parallel()
	c, rt, clk, _ := markedClient(t)
	base := rt.count(probeHost)

	const rounds = 200
	step := 500 * time.Millisecond // 大于探测间隔: 每个请求都是探针; 200 轮共 100 秒, 远超 60 秒的有效期
	for i := 0; i < rounds; i++ {
		clk.Advance(step)
		if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/keep")); !isCleanNXDOMAIN(err) || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("第 %d 轮: 探针应拿到干净的 NXDOMAIN, 实际 %v", i, err)
		}
	}
	if !c.dead.has(probeHost) {
		t.Error("每个 NXDOMAIN 探针都该把记忆续期, 100 秒后它不该被忘掉")
	}
	if got := rt.count(probeHost); got != base+rounds {
		t.Errorf("每轮只发一次尝试 (探针), 期望 %d 次, 实际 %d", base+rounds, got)
	}
	// 没人再问了: 一个有效期之后作废 (内存的界)
	clk.Advance(deadHostTTL + time.Second)
	if c.dead.has(probeHost) {
		t.Error("超过一个有效期没有请求碰它, 记忆应作废")
	}
}

// 探针拿到的不是干净的 NXDOMAIN (这里是连接被拒绝: DNS 已经恢复, 主机没起来): 那不能证明域名还不存在,
// 记忆忘掉, 这个请求接着走完剩下的重试 (跟没有记忆时一样); 下一个请求也照常付满三次尝试。
func TestProbeOtherErrorForgetsMemoryAndRetriesLikeBefore(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	// DNS 恢复了, 但主机拒绝连接
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		return nil, refusedErr()
	})

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) || isCleanNXDOMAIN(err) {
		t.Fatalf("应是普通的连接失败, 实际 %v", err)
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("探针的第一次尝试不是 NXDOMAIN, 该请求应接着走完三次尝试 (共 %d 次), 实际 %d", base+3, got)
	}
	if c.dead.size() != 0 {
		t.Error("探针没能确认域名仍不存在, 记忆应被忘掉")
	}
	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/next")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("记忆已忘掉, 下一个请求应照常尝试并失败, 实际 %v", err)
	}
	if got := rt.count(probeHost); got != base+3+3 || c.dead.size() != 0 {
		t.Errorf("下一个请求应付满三次尝试且不再被记住: calls=%d dead=%d", got, c.dead.size())
	}
}

// 探针的第一次尝试不是 NXDOMAIN (连接被拒绝), 之后的两次尝试却是同一个名字的干净 NXDOMAIN:
// "探针"的身份到第一次尝试结束就该卸掉 —— 后两次是这个请求接着走的普通重试, 不能再按
// "探针拿到同名 NXDOMAIN 就提前收工"省掉第三次尝试。评审用变异证明这条原本没有测试守着:
// 删掉 Do 里的 probe = false, 整个套件仍然全绿 (请求会在第二次尝试就返回)。
func TestProbeFlagIsClearedAfterTheFirstAttempt(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	var n atomic.Int32
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		if n.Add(1) == 1 {
			return nil, refusedErr() // 探针的第一次尝试: DNS 恢复了, 主机拒绝连接
		}
		return nil, nxdomain(r.URL.Hostname()) // 之后两次重试又撞上同名的 NXDOMAIN
	})

	_, err := c.Do(t.Context(), getReq("http://"+probeHost+"/probe"))
	if err == nil || errors.Is(err, ErrHostUnresolvable) || !isCleanNXDOMAIN(err) {
		t.Fatalf("应返回最后一次尝试的 NXDOMAIN (真实尝试, 不是快速失败), 实际 %v", err)
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("探针的第一次尝试不是 NXDOMAIN, 该请求应走完三次尝试 (共 %d 次), 实际 %d 次 (提前收工了?)", base+3, got)
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, probeHost) {
		t.Errorf("这个请求不是每次都是干净的 NXDOMAIN: 记忆应忘掉、也不该留嫌疑: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, probeHost))
	}
}

// 探针的 DNS 错误名字对不上 (这里是主机自己应答了跳转, 跳转的目标另一个域名 NXDOMAIN):
// 那说明被探的主机本身是活的, 不能当成"仍不存在"续期。
func TestProbeNXDOMAINForAnotherNameIsNotAConfirmation(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	const other = "other.example.test"
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		return nil, nxdomain(other)
	})

	if _, err := c.Do(t.Context(), getReq("http://"+probeHost+"/redirect")); err == nil {
		t.Fatal("跳转目标不存在, 请求应失败")
	}
	if c.dead.has(probeHost) {
		t.Error("NXDOMAIN 说的是另一个名字, 被探的主机不该被续期, 记忆应忘掉")
	}
	if got := rt.count(probeHost); got != base+3 {
		t.Errorf("不是对本主机的确认, 该请求应走完三次尝试 (共 %d 次), 实际 %d", base+3, got)
	}
	// 三次都是同一个死名字的干净 NXDOMAIN: 沿用原有的确认逻辑 (宽限期照旧), 那个名字成了嫌疑
	if !isSuspect(&c.dead, other) || c.dead.has(other) {
		t.Error("三次尝试都是 other 的 NXDOMAIN, 应按原有逻辑把 other 记成嫌疑 (宽限期内不直接记成不存在)")
	}
}

// 并发的请求里只有一个变成探针: 探针占名额是在同一把锁里完成的, 其余请求直接失败,
// 不会因为探针还没回来就一股脑都发出去。
func TestConcurrentRequestsProduceOneProbe(t *testing.T) {
	t.Parallel()
	c, rt, _, _ := markedClient(t)
	base := rt.count(probeHost)
	release := make(chan struct{})
	var inFlight atomic.Int32
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		rt.mu.Lock()
		rt.calls[r.URL.Hostname()]++
		rt.mu.Unlock()
		inFlight.Add(1)
		<-release // 探针一直不回来, 看其余请求会不会也变成探针
		return nil, nxdomain(r.URL.Hostname())
	})

	const workers = 32
	var wg sync.WaitGroup
	var fastFailed atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Do(context.Background(), getReq("http://"+probeHost+"/c"))
			if errors.Is(err, ErrHostUnresolvable) {
				fastFailed.Add(1)
			}
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for fastFailed.Load() < workers-1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := fastFailed.Load(); got != workers-1 {
		close(release)
		wg.Wait()
		t.Fatalf("32 个并发请求里应有 31 个直接失败, 实际 %d 个", got)
	}
	if got := inFlight.Load(); got != 1 {
		t.Errorf("探针还没回来时, 真实在途的尝试应恰好 1 个, 实际 %d", got)
	}
	close(release)
	wg.Wait()
	if got := rt.count(probeHost); got != base+1 {
		t.Errorf("32 个并发请求应只多出 1 次真实尝试 (累计 %d 次), 实际 %d", base+1, got)
	}
}

// 探针被取消 (上下文取消): 不算探针的结果, 记忆原样保留, 下一个探测时间到了还会再探。
func TestCancelledProbeKeepsTheMemory(t *testing.T) {
	t.Parallel()
	c, rt, clk, down := markedClient(t)
	base := rt.count(probeHost)
	live := c.http.Transport
	c.http.Transport = funcRT(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	fail0 := c.Failures()
	if _, err := c.Do(ctx, getReq("http://"+probeHost+"/cancel")); !errors.Is(err, context.Canceled) {
		t.Fatalf("应因上下文取消而失败, 实际 %v", err)
	}
	if !c.dead.has(probeHost) {
		t.Error("取消的探针不是探测结果, 记忆应保留")
	}
	if c.Failures() != fail0 {
		t.Errorf("上下文取消不记为传输失败: failures %d -> %d", fail0, c.Failures())
	}

	// 网络恢复, 探测间隔过了: 下一个请求再探, 探针成功
	c.http.Transport = live
	down.Store(false)
	clk.Advance(deadHostProbeGap)
	if resp, err := c.Do(t.Context(), getReq("http://"+probeHost+"/again")); err != nil || resp.Status != 200 {
		t.Fatalf("恢复后的探针应成功: %v", err)
	}
	if c.dead.size() != 0 || rt.count(probeHost) != base+1 {
		t.Errorf("成功之后应忘掉记忆: dead=%d calls=%d (应为 %d)", c.dead.size(), rt.count(probeHost), base+1)
	}
}

// deadHosts.admit / confirm / remove 的单元语义, 与 Client 无关。
func TestDeadHostAdmitVerdicts(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}

	if v := d.admit("a.example.test"); v != hostNotDead {
		t.Fatalf("没有记忆的主机应是 hostNotDead, 实际 %v", v)
	}
	d.add("a.example.test")
	if v := d.admit("a.example.test"); v != hostProbe {
		t.Fatalf("刚记下的主机第一个请求应是探针, 实际 %v", v)
	}
	if v := d.admit("a.example.test"); v != hostFailFast {
		t.Fatalf("探针刚占过名额, 紧接着的请求应直接失败, 实际 %v", v)
	}
	clk.Advance(deadHostProbeGap - time.Millisecond)
	if v := d.admit("a.example.test"); v != hostFailFast {
		t.Fatalf("差 1 毫秒到间隔应直接失败, 实际 %v", v)
	}
	clk.Advance(time.Millisecond)
	if v := d.admit("a.example.test"); v != hostProbe {
		t.Fatalf("间隔一到应是探针, 实际 %v", v)
	}

	// confirm 续期; 对不存在的主机不复活它
	clk.Advance(deadHostTTL - time.Second)
	d.confirm("a.example.test")
	clk.Advance(deadHostTTL - time.Second)
	if !d.has("a.example.test") {
		t.Error("confirm 应把有效期续到从现在起一个 TTL")
	}
	d.confirm("never.example.test")
	if d.size() != 1 || d.has("never.example.test") {
		t.Error("confirm 不该复活或新建不存在的记忆")
	}

	// remove 之后是 hostNotDead, 镜像计数归零
	d.remove("a.example.test")
	if v := d.admit("a.example.test"); v != hostNotDead || d.n.Load() != 0 {
		t.Errorf("remove 之后应是 hostNotDead 且镜像计数归零: %v n=%d", v, d.n.Load())
	}

	// 到期作废
	d.add("b.example.test")
	clk.Advance(deadHostTTL)
	if v := d.admit("b.example.test"); v != hostNotDead || d.size() != 0 {
		t.Errorf("到期后应是 hostNotDead 且条目被清掉: %v size=%d", v, d.size())
	}
	// 空主机名不处置
	if v := d.admit(""); v != hostNotDead {
		t.Errorf("空主机名应是 hostNotDead, 实际 %v", v)
	}
}

// 空集合的 admit 走无锁快路径: 没有死域名的常规扫描不该因为多了探针机制而多一次分配。
func TestDeadHostAdmitEmptySetIsCheap(t *testing.T) {
	var d deadHosts
	if allocs := testing.AllocsPerRun(1000, func() { _ = d.admit("a.example.test") }); allocs != 0 {
		t.Errorf("空集合的 admit 不该有分配, 实际 %v", allocs)
	}
}

// 应答过的主机按 DNS 的口径规范化后登记 (不分大小写、末尾的点不算): 否则 URL 里写成 Live.EXAMPLE.test.
// 的请求应答之后, 记的是另一个名字, 之后 DNS 报的 live.example.test 的 NXDOMAIN 就认不出它应答过。
// 应答是在拿到 HTTP 响应的那一刻记下的 (不再为此重新解析 URL), 规范化也在那里做。
func TestAnsweredHostIsRecordedInDNSForm(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	if _, err := c.Do(t.Context(), getReq("http://Live.EXAMPLE.test.:8080/x")); err != nil {
		t.Fatal(err)
	}
	if !c.answered.has("live.example.test") {
		t.Error("应答过的主机应按规范化的名字登记 live.example.test")
	}
	if n := c.answered.size(); n != 1 {
		t.Errorf("应只登记 1 个主机名, 实际 %d", n)
	}
}
