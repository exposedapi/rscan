package httpx

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 这一组测试把评审里"比改动之前更糟"的三个夹具固化下来:
//
//	B3   从没应答过的非目标主机上, 一次完整重试都在 NXDOMAIN 里的中断 (持续超过约 0.6 秒)
//	B3d  通配符扫描探活出来的主机 (New 之后才追加进 cfg.SeedURLs) 上的同一种中断
//	时间型  每 50 毫秒一个请求、1.5 秒的干净 NXDOMAIN 中断
//
// 对照的口径是"改动之前" (BEFORE: NXDOMAIN 也照旧重试, 什么都不记): 中断一结束就能用。
// 死域名记忆 (BASE) 把这三个夹具都做成了 "ok=0": 记住之后 60 秒内所有请求直接失败。
// 现在的半开探测要在这三个夹具上追平 BEFORE, 同时真死域名仍然比 BEFORE 便宜得多。
//
// 用编好剧本的传输层 (不碰网络、不拨号), 时间相关的部分用注入的时钟, 不靠真等。

// scriptedRT 是按"主机 + 该主机的第几次调用"编好剧本的传输层。
// script 返回 nil 表示应答 200, 返回错误则该次调用以这个错误失败。
type scriptedRT struct {
	mu     sync.Mutex
	calls  map[string]int // 每个主机被调用了几次
	total  int            // 所有主机的调用总数 (即真实发出的尝试数)
	script func(host string, n int) error
}

func (s *scriptedRT) RoundTrip(r *http.Request) (*http.Response, error) {
	host := r.URL.Hostname()
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[host]++
	n := s.calls[host]
	s.total++
	s.mu.Unlock()
	if s.script != nil {
		if err := s.script(host, n); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}},
		Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

func (s *scriptedRT) count(host string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[host]
}

func (s *scriptedRT) totalCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

// newScriptedClient 造一个授权 *.example.test、每个请求最多三次尝试的客户端, 传输层按剧本走。
func newScriptedClient(t *testing.T, script func(host string, n int) error, mut func(*config.Config)) (*Client, *scriptedRT) {
	t.Helper()
	c := newTestClient(t, "http://target.example.test/", func(cfg *config.Config) {
		cfg.Retries = 2
		cfg.AllowHosts = []string{"*.example.test"}
		cfg.MaxRequests = 100000
		if mut != nil {
			mut(cfg)
		}
	})
	rt := &scriptedRT{script: script}
	c.http.Transport = rt
	return c, rt
}

// doLoop 对同一个主机顺序发 n 个请求, 数成功和失败。
func doLoop(c *Client, host string, n int) (ok, fail int) {
	for i := 1; i <= n; i++ {
		resp, err := c.Do(context.Background(), getReq(fmt.Sprintf("http://%s/p%d", host, i)))
		if err == nil && resp.Status == 200 {
			ok++
		} else {
			fail++
		}
	}
	return ok, fail
}

// timeoutDNSErr 造一个 DNS 超时: 不是干净的 NXDOMAIN, 不能算"域名不存在"的定论。
func timeoutDNSErr(host string) error {
	return &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
}

// B3: 从没应答过的非目标主机, DNS 对头 3 次调用 (恰好一次完整重试) 都答假 NXDOMAIN, 随后恢复。
// BEFORE: ok=999 fail=1 (第一个请求三次都撞在中断里, 之后一切正常), 共 1002 次尝试。
// BASE:   ok=0 fail=1000 (记住之后 60 秒内所有请求直接失败, 只发了 3 次尝试)。
// 半开探测: 记忆刚建立时第一个后来的请求就是探针, 它拿到应答, 记忆被忘掉 —— 追平 BEFORE 的数字。
func TestOutageLongerThanRetryWindowRecoversLikeBefore(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)

	ok, fail := doLoop(c, host, 1000)
	if ok < 999 || fail > 1 {
		t.Errorf("中断结束后应立刻可用 (BEFORE: ok=999 fail=1), 实际 ok=%d fail=%d", ok, fail)
	}
	if rt.totalCalls() > 1002 || c.Sent() > 1002 {
		t.Errorf("尝试数不该超过 BEFORE 的 1002 次, 实际 rtCalls=%d sent=%d", rt.totalCalls(), c.Sent())
	}
	if c.dead.size() != 0 || !c.answered.has(host) {
		t.Errorf("恢复之后记忆应被忘掉且记为应答过: dead=%d answered=%v", c.dead.size(), c.answered.has(host))
	}
}

// B3d: 通配符扫描探活出来的主机, 是 New 之后 discoverHosts 才追加进 cfg.SeedURLs 的
// (engine.go 先 httpx.New, 后 discoverHosts), 客户端在 New 时看不到它。
// BEFORE: ok=999 fail=1。BASE: ok=0 fail=1000。
//
// 这条不调用 MarkAuthoritative, 只靠探针: 就算保护没接上, 恢复也不能比 BEFORE 差。
func TestLateSeedHostRecoversWithoutMarkAuthoritative(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	c.cfg.SeedURLs = append(c.cfg.SeedURLs, "http://"+host+"/") // 与 discoverHosts 一样, 在 New 之后追加

	ok, fail := doLoop(c, host, 1000)
	if ok < 999 || fail > 1 || rt.totalCalls() > 1002 {
		t.Errorf("BEFORE 是 ok=999 fail=1 共 1002 次尝试, 实际 ok=%d fail=%d rtCalls=%d", ok, fail, rt.totalCalls())
	}
}

// 同一个 B3d, 但像 engine.go 那样在追加之后调用 MarkAuthoritative: 这个主机从头到尾不会被记成不存在,
// 连探针都用不着 —— 数字与 BEFORE 逐项一致 (第一个请求的三次尝试全撞在中断里, 之后一切正常)。
func TestMarkAuthoritativeProtectsLateSeedHostFromTheStart(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && n <= 3 {
			return nxdomain(h)
		}
		return nil
	}, nil)
	c.cfg.SeedURLs = append(c.cfg.SeedURLs, "http://"+host+"/")
	c.MarkAuthoritative(c.cfg.SeedURLs[len(c.cfg.SeedURLs)-1:]...)

	if _, err := c.Do(t.Context(), getReq("http://"+host+"/first")); err == nil {
		t.Fatal("第一个请求的三次尝试都撞在中断里, 应失败")
	}
	if c.dead.size() != 0 {
		t.Fatal("种子主机不该被记成不存在 (根本不需要靠探针捡回来)")
	}
	ok, fail := doLoop(c, host, 999)
	if ok != 999 || fail != 0 || rt.totalCalls() != 1002 || c.Sent() != 1002 {
		t.Errorf("应与 BEFORE 一致 (第 2 个请求起全部成功, 共 1002 次尝试), 实际 ok=%d fail=%d rtCalls=%d sent=%d",
			ok, fail, rt.totalCalls(), c.Sent())
	}
}

// 种子主机 (即使永久不存在) 每个请求都付满三次尝试, 什么都不记 —— 与 BEFORE 一致:
// 使用者喂进来的地址不可达该是看得见的失败, 而不是被静默地记住。
func TestMarkAuthoritativeHostKeepsRetryingEveryRequest(t *testing.T) {
	const host = "disc.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	c.MarkAuthoritative("http://" + host + "/")

	for i := 0; i < 4; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, i))); err == nil {
			t.Fatal("永久不存在的主机应失败")
		}
	}
	if got := rt.count(host); got != 12 {
		t.Errorf("4 个请求应各付满三次尝试共 12 次, 实际 %d", got)
	}
	if c.dead.size() != 0 {
		t.Error("种子主机不该进名单")
	}
}

// 开环的时间型夹具: 每个请求结束之后隔 50 毫秒再发下一个, DNS 在一段时间内答假 NXDOMAIN, 然后自行恢复;
// 主机从没应答过。注入的钟和退避替身让结果确定: 剧本按钟判断"还在不在中断里", 一个付满三次尝试的失败请求
// 在钟上走 0.6 秒 (两次退避 0.2 + 0.4), 快速失败和探针走 0 秒。
// 真时钟版本 (评审用): 1.5 秒中断, BEFORE ok=90 fail=2, BASE ok=0 fail=108。

// openLoopRun 按上面的口径跑完 window 这么长的钟, 返回 (成功数, 失败数, 第一次成功的时刻)。
// 每个请求结束之后回调 after (开始的时刻、是否成功); 没有就不回调。
func openLoopRun(t *testing.T, c *Client, clk *fakeClock, start time.Time, host string, interval, window time.Duration, after func(begin time.Duration, good bool)) (ok, fail int, firstOK time.Duration) {
	t.Helper()
	firstOK = -1
	for clk.Now().Sub(start) < window {
		begin := clk.Now().Sub(start)
		resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/t%d", host, begin/time.Millisecond)))
		good := err == nil && resp.Status == 200
		if good {
			ok++
			if firstOK < 0 {
				firstOK = begin
			}
		} else {
			fail++
		}
		if after != nil {
			after(begin, good)
		}
		clk.Advance(interval)
	}
	return ok, fail, firstOK
}

// beforeOpenLoop 是"改动之前"在同一个开环夹具上的数字: 没有任何记忆, 每个请求最多三次尝试
// (相隔 0.2 秒、0.4 秒), 第一次落在中断结束之后的尝试成功。返回成功数、失败数、真实尝试数, 用来断言"追平"。
func beforeOpenLoop(outage, interval, window time.Duration) (ok, fail, calls int) {
	offsets := []time.Duration{0, 200 * time.Millisecond, 600 * time.Millisecond}
	now := time.Duration(0)
	for now < window {
		done := false
		for a, off := range offsets {
			if now+off >= outage {
				now += off
				calls += a + 1
				done = true
				break
			}
		}
		if done {
			ok++
		} else {
			fail++
			now += offsets[len(offsets)-1]
			calls += len(offsets)
		}
		now += interval
	}
	return ok, fail, calls
}

// 短的中断 (盖得住的范围内): 这一串确认撑不过宽限期, 主机根本不会被记成不存在 ——
// 每个请求都与改动之前一样走完整的重试, 数字逐项追平 BEFORE (成功、失败数都相等), 中断一结束就能用。
func TestShortOutageOpenLoopMatchesBeforeExactly(t *testing.T) {
	const (
		host     = "flap.example.test"
		interval = 50 * time.Millisecond
		window   = 6 * time.Second
	)
	// 1.5 秒是评审的夹具; 2.4 秒接近"撑不到被记上"的上界 (见 deadHostGrace)
	for _, outage := range []time.Duration{300 * time.Millisecond, 1500 * time.Millisecond, 2400 * time.Millisecond} {
		t.Run(outage.String(), func(t *testing.T) {
			var clk *fakeClock
			var start time.Time
			c, rt := newScriptedClient(t, func(h string, n int) error {
				if h == host && clk.Now().Sub(start) < outage {
					return nxdomain(h)
				}
				return nil
			}, nil)
			clk = simulate(c)
			start = clk.Now()

			marked := false
			ok, fail, _ := openLoopRun(t, c, clk, start, host, interval, window, func(time.Duration, bool) {
				marked = marked || c.dead.size() > 0
			})
			wantOK, wantFail, wantCalls := beforeOpenLoop(outage, interval, window)
			if ok != wantOK || fail != wantFail {
				t.Errorf("应逐项追平 BEFORE (ok=%d fail=%d), 实际 ok=%d fail=%d", wantOK, wantFail, ok, fail)
			}
			if marked {
				t.Errorf("没撑过宽限期的中断不该把主机记成不存在")
			}
			if rt.totalCalls() != wantCalls {
				t.Errorf("真实尝试数应与 BEFORE 一致 (%d), 实际 %d", wantCalls, rt.totalCalls())
			}
		})
	}
}

// 长的中断 (撑过了宽限期, 主机被记成不存在): 恢复靠探针 —— 中断结束之后最多再晚一个探测间隔加一个请求间隔就
// 全部成功 (追平 BEFORE, 差几个请求的余量), 并且被记住之后真实发出的失败尝试全是探针,
// 至多每个探测间隔一个, 外加记忆刚建立时允许的那一个: 真死域名的便宜仍然在。
func TestLongFalseNXDOMAINRecoversWithinOneProbeGap(t *testing.T) {
	const (
		host     = "flap.example.test"
		interval = 50 * time.Millisecond
		outage   = 6 * time.Second
		window   = 12 * time.Second
	)
	var clk *fakeClock
	var start time.Time
	c, rt := newScriptedClient(t, func(h string, n int) error {
		if h == host && clk.Now().Sub(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk = simulate(c)
	start = clk.Now()

	markedAt := time.Duration(-1)
	callsAtMark, okAfterMark := 0, 0
	okAfterOutage, requestsAfterOutage, lateFail := 0, 0, 0
	_, _, firstOK := openLoopRun(t, c, clk, start, host, interval, window, func(begin time.Duration, good bool) {
		if markedAt < 0 && c.dead.size() > 0 {
			markedAt, callsAtMark = begin, rt.totalCalls()
		} else if markedAt >= 0 && good {
			okAfterMark++
		}
		if begin >= outage {
			requestsAfterOutage++
			if good {
				okAfterOutage++
			}
			// 中断结束一个探测间隔加一个请求间隔之后, 一个都不该再失败
			if !good && begin >= outage+deadHostProbeGap+interval {
				lateFail++
			}
		}
	})
	if markedAt < 0 {
		t.Fatal("测试前提不成立: 撑过宽限期的中断应把主机记成不存在")
	}
	if markedAt < deadHostGrace {
		t.Errorf("宽限期 %v 之内不该被记上, 实际第 %v 个请求时就记上了", deadHostGrace, markedAt)
	}

	// BEFORE 在中断一结束就恢复 (requestsAfterOutage 个请求全部成功); 允许晚一个探测间隔的余量
	slack := int(deadHostProbeGap/interval) + 1
	if okAfterOutage < requestsAfterOutage-slack || lateFail != 0 {
		t.Errorf("中断结束后应在一个探测间隔内恢复: 中断后 %d 个请求只成功 %d 个 (允许少 %d 个), 晚于间隔的失败 %d 个",
			requestsAfterOutage, okAfterOutage, slack, lateFail)
	}
	if firstOK < outage || firstOK > outage+deadHostProbeGap+interval {
		t.Errorf("第一次成功应在中断结束 (%v) 之后一个探测间隔内, 实际 %v", outage, firstOK)
	}
	// 被记上之后真实发出的失败尝试全是探针 (成功的尝试不算): 至多每个探测间隔一个, 外加记忆刚建立时允许的那一个
	failedProbes := rt.totalCalls() - callsAtMark - okAfterMark
	maxProbes := 1 + int((outage-markedAt)/deadHostProbeGap) + 1
	t.Logf("中断后 %d 个请求成功 %d 个, 第一次成功在 %v, 被记上在 %v, 失败探针 %d 个 (上限 %d)",
		requestsAfterOutage, okAfterOutage, firstOK, markedAt, failedProbes, maxProbes)
	if failedProbes > maxProbes {
		t.Errorf("中断期间失败的探针应不超过 %d (每个探测间隔一个), 实际 %d", maxProbes, failedProbes)
	}
}

// 真死域名仍然比 BEFORE 便宜得多 (BASE 的提速要保住): 永久不存在的主机连发 200 个请求,
// BEFORE 每个请求付 3 次尝试外加约 0.6 秒退避 (共 600 次尝试、约两分钟); 现在只有宽限期内的那几个请求付满三次
// (持续被请求的死域名: 确认的跨度要 2 秒, 每个确认在钟上走 0.6 秒, 约 5 个), 之后每个请求只记 1 个预算单位,
// 真实发出的尝试只有"每个探测间隔一个探针"。
func TestDeadHostStillCostsFarLessThanBefore(t *testing.T) {
	const (
		host   = "gone.example.test"
		n      = 200
		step   = 5 * time.Millisecond
		beCost = 3 * n // BEFORE 的尝试数
	)
	c, rt := newScriptedClient(t, func(h string, k int) error { return nxdomain(h) }, nil)
	clk := simulate(c)

	fullPriced := 0
	for i := 0; i < n; i++ {
		before := rt.count(host)
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, i))); err == nil {
			t.Fatal("死域名应失败")
		}
		if rt.count(host)-before == 3 {
			fullPriced++ // 付满了三次尝试 (宽限期内, 或记上时的那一个)
		}
		clk.Advance(step)
	}

	// 宽限期内的请求数有界: 每个确认在钟上走 0.6 秒, 跨度要满 deadHostGrace
	maxFull := int(deadHostGrace/(600*time.Millisecond)) + 2
	if fullPriced > maxFull {
		t.Errorf("宽限期内付满三次尝试的请求应不超过 %d 个, 实际 %d", maxFull, fullPriced)
	}
	// 被记上之后走过的钟: 至多每个探测间隔一个探针 (+首个立即探针)
	maxProbes := 1 + int(time.Duration(n)*step/deadHostProbeGap) + 1
	if got := rt.count(host); got > 3*fullPriced+maxProbes || got >= beCost/5 {
		t.Errorf("真实尝试应远少于 BEFORE 的 %d 次 (至多 3×%d + %d 个探针), 实际 %d", beCost, fullPriced, maxProbes, got)
	}
	if want := int64(3*fullPriced + (n - fullPriced)); c.Sent() != want {
		t.Errorf("预算口径不变: 完整请求 3 个单位, 其余每个 1 个, 期望 %d, 实际 %d", want, c.Sent())
	}
}

// 混合的错误序列不算"三次都是干净的 NXDOMAIN": 只要有一次不是 (超时、拒绝连接), 无论在第几次,
// 都不能算一次确认 (连嫌疑都不算)。评审用变异证明这条原本没有测试守着: 把"每次都是 NXDOMAIN"的条件改成
// "见过 NXDOMAIN 就行", 整个套件仍然全绿。
// N = 干净的 NXDOMAIN, T = DNS 超时, R = 连接被拒绝; 序列走完之后传输层恢复正常。
// 宽限期之后, 一次完整的确认只是把主机记成嫌疑 (要再跨过宽限期才记上), 所以对照组 NNN 的期望是"成了嫌疑"。
func TestMixedErrorSequencesNeverConfirmDead(t *testing.T) {
	cases := []struct {
		seq         string
		wantSuspect bool
	}{
		{"NNN", true}, // 对照: 三次都是干净的 NXDOMAIN 才算一次确认
		{"NNT", false},
		{"NTN", false},
		{"TNN", false},
		{"NNR", false},
		{"RNN", false},
		{"NRN", false},
	}
	for _, tc := range cases {
		t.Run(tc.seq, func(t *testing.T) {
			t.Parallel()
			const host = "mix.example.test"
			c, rt := newScriptedClient(t, func(h string, n int) error {
				if h != host || n > len(tc.seq) {
					return nil
				}
				switch tc.seq[n-1] {
				case 'N':
					return nxdomain(h)
				case 'T':
					return timeoutDNSErr(h)
				default:
					return refusedErr()
				}
			}, nil)

			if _, err := c.Do(t.Context(), getReq("http://"+host+"/first")); err == nil {
				t.Fatal("三次尝试都失败, 第一个请求应失败")
			}
			if got := rt.count(host); got != 3 {
				t.Fatalf("应付满三次尝试, 实际 %d", got)
			}
			if c.dead.size() != 0 {
				t.Fatalf("序列 %s: 一次确认 (哪怕是完整的) 不该直接记成不存在", tc.seq)
			}
			if suspect := isSuspect(&c.dead, host); suspect != tc.wantSuspect {
				t.Fatalf("序列 %s: 成为嫌疑 = %v, 期望 %v", tc.seq, suspect, tc.wantSuspect)
			}
			// 下一个请求照常发出去并成功 (传输层已恢复)
			resp, err := c.Do(t.Context(), getReq("http://"+host+"/second"))
			if err != nil || resp.Status != 200 {
				t.Fatalf("序列走完之后传输层已恢复, 下一个请求应成功: %v", err)
			}
			if got := rt.count(host); got != 4 {
				t.Errorf("下一个请求应只发一次尝试就成功, 累计 %d", got)
			}
		})
	}
}
