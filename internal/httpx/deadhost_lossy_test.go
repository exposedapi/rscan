package httpx

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// 解析器丢包时, DNS 超时 / 临时性 DNS 故障算"证据断了" (R5G)。
//
// 背景: R5F 曾把它们当成中性 (既不确认也不作废嫌疑记录), 为的是让"死主机躲在丢包的解析器后面"也能被记上、享受提速。
// 评审 R5F 证明这个换法是负优化: 一次持续约 3.2 秒以上的假 NXDOMAIN 中断, 若解析器同时丢包 (Windows 的
// WSATRY_AGAIN 就算 DNS 错误), 中断里夹着的干净 NXDOMAIN 被串成一串、跨过宽限期而记上, 闭环排空的队列在微秒内被丢光——
// 比 BASE、也比改动之前丢得更多 (36 行网格里 24 行低于 BASE; 例: 八个工作协程、中断 3.5 秒、p = 0.9, 成功数
// BEFORE 260 | BASE 260 | R5F 0)。真死主机和"丢包解析器上的假中断"在中断结束之前长得一模一样, 局部信号分不开,
// 所以按"宁可不记"处理: 回到 BASE 的口径——任何不是"每次尝试都是干净 NXDOMAIN"的请求结果 (含 DNS 超时、临时故障)
// 都作废嫌疑记录, 宽限期重新计。
//
// 明说的代价 (已记入 client.go 的注释): 死主机躲在丢包的解析器后面时记不上, 每个请求照旧付满三次尝试,
// 花费等于改动之前 (不会更差), 但没有提速。解析器干净 (p = 1) 时一切照旧: 记得上、有提速。
//
// 夹具: 注入的钟加上"接力棒"调度器 (batonSched), 让多个工作协程在虚拟时间里确定地交替——
// 不靠真等、不受机器负载影响, 与真实时钟下的评审夹具同口径 (付满三次尝试的失败请求在钟上走 0.6 秒,
// 快速失败走 0 秒, DNS 超时本身不耗时)。

func temporaryDNSErr(host string) error {
	return &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
}

// 剧本里"每次尝试"的随机数: 固定种子的线性同余 (同一时刻只有持接力棒的协程在用, 不需要锁)。
// 种子先过一遍 splitmix64 的混合: 相邻的小种子直接喂线性同余, 开头几个数几乎一样 (实测三个种子的前十几次抽样同号),
// 网格里的"三个种子"就成了同一个种子。
type lossyDraw struct{ state uint64 }

func newLossyDraw(seed uint64) *lossyDraw {
	z := seed + 0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return &lossyDraw{state: z ^ (z >> 31)}
}

func (l *lossyDraw) next() float64 {
	l.state = l.state*6364136223846793005 + 1442695040888963407
	return float64(l.state>>11) / float64(uint64(1)<<53)
}

// batonSched 是确定性的协作式调度器: 同一时刻只有持"接力棒"的协程在跑, 它调用 sleep (退避) 时把自己按醒来时刻
// 排进队列、把接力棒交给醒得最早的那个 (并把钟拨到那一刻); 协程结束时也交出接力棒。于是 W 个协程的交错顺序
// 只取决于虚拟时间, 不取决于操作系统的调度。
type batonSched struct {
	mu  sync.Mutex
	clk *fakeClock
	q   batonQueue
	seq int
}

type batonWaiter struct {
	wake time.Time
	seq  int
	ch   chan struct{}
}

type batonQueue []*batonWaiter

func (q batonQueue) Len() int { return len(q) }
func (q batonQueue) Less(i, j int) bool {
	if q[i].wake.Equal(q[j].wake) {
		return q[i].seq < q[j].seq
	}
	return q[i].wake.Before(q[j].wake)
}
func (q batonQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *batonQueue) Push(x any)   { *q = append(*q, x.(*batonWaiter)) }
func (q *batonQueue) Pop() any {
	old := *q
	w := old[len(old)-1]
	*q = old[:len(old)-1]
	return w
}

func (s *batonSched) enqueueLocked(wake time.Time) *batonWaiter {
	s.seq++
	w := &batonWaiter{wake: wake, seq: s.seq, ch: make(chan struct{}, 1)}
	heap.Push(&s.q, w)
	return w
}

// handOffLocked 把接力棒交给醒得最早的协程, 并把钟拨到它醒来的时刻 (钟只往前走)。
func (s *batonSched) handOffLocked() {
	if s.q.Len() == 0 {
		return
	}
	w := heap.Pop(&s.q).(*batonWaiter)
	if d := w.wake.Sub(s.clk.Now()); d > 0 {
		s.clk.Advance(d)
	}
	w.ch <- struct{}{}
}

// sleep 是注入给 Client 的退避替身。
func (s *batonSched) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	w := s.enqueueLocked(s.clk.Now().Add(d))
	s.handOffLocked()
	s.mu.Unlock()
	<-w.ch
	return ctx.Err()
}

// lossyOutageRun 是评审的"闭环排空 + 解析器丢包的假 NXDOMAIN 中断"夹具 (确定版):
// workers 个工作协程从共享队列取 n 个 URL, 对一个从没应答过的非目标主机逐个请求; 中断从第一次接触 (钟的 0 点) 起算,
// 期间每次尝试以概率 p 得到干净的 NXDOMAIN、否则 DNS 超时 (temporary 为真时是临时性 DNS 故障); 之后主机恢复。
// authoritative 为真时把该主机登记成扫描目标——目标永不进死域名名单, 行为就是 BEFORE (什么都不记, 每个请求付满三次尝试),
// 用来在同一剧本上给出 BEFORE 的数字。返回成功数、真实尝试数、最终是否有主机被记上。
func lossyOutageRun(t *testing.T, workers int, p float64, seed uint64, outage time.Duration, n int, temporary, authoritative bool) (ok, calls int, marked bool) {
	t.Helper()
	const host = "other.example.test"
	var clk *fakeClock
	var start time.Time
	draw := newLossyDraw(seed)
	c, rt := newScriptedClient(t, func(h string, k int) error {
		if h == host && clk.Now().Sub(start) < outage {
			if draw.next() < p {
				return nxdomain(h)
			}
			if temporary {
				return temporaryDNSErr(h)
			}
			return timeoutDNSErr(h)
		}
		return nil
	}, func(cfg *config.Config) {
		if authoritative {
			cfg.Targets = append(cfg.Targets, "http://"+host+"/")
		}
	})
	clk = newFakeClock()
	start = clk.Now()
	c.dead.now = clk.Now
	sched := &batonSched{clk: clk}
	c.sleep = sched.sleep

	next, okc := 0, 0 // 只有持接力棒的协程碰它们
	var wg sync.WaitGroup
	sched.mu.Lock()
	for i := 0; i < workers; i++ {
		w := sched.enqueueLocked(start)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-w.ch
			for next < n {
				j := next
				next++
				resp, err := c.Do(context.Background(), getReq(fmt.Sprintf("http://%s/q%d", host, j)))
				if err == nil && resp.Status == 200 {
					okc++
				}
			}
			sched.mu.Lock()
			sched.handOffLocked()
			sched.mu.Unlock()
		}()
	}
	sched.handOffLocked()
	sched.mu.Unlock()
	wg.Wait()
	return okc, rt.totalCalls(), c.dead.size() > 0
}

// 夹具自检: 一个工作协程 + BEFORE 口径 (目标主机不记死) 的中断, 成功数和尝试数与 beforeClosedLoop 的解析式逐项相等
// (接力棒调度器在单协程时退化成顺序执行, 钟上的走法与 simulate 一致); 同一剧本跑两遍结果必须相同 (确定性)。
func TestLossyOutageFixtureMatchesTheClosedFormBefore(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 5 * time.Second} {
		ok, calls, marked := lossyOutageRun(t, 1, 1.0, 1, outage, n, false, true)
		wantOK, wantCalls := beforeClosedLoop(outage, n)
		if ok != wantOK || calls != wantCalls || marked {
			t.Errorf("中断 %v: 夹具的 BEFORE 应与解析式一致: ok %d/%d 尝试 %d/%d 记上=%v", outage, ok, wantOK, calls, wantCalls, marked)
		}
	}
	a1, c1, _ := lossyOutageRun(t, 8, 0.7, 3, 5*time.Second, n, false, false)
	a2, c2, _ := lossyOutageRun(t, 8, 0.7, 3, 5*time.Second, n, false, false)
	if a1 != a2 || c1 != c2 {
		t.Errorf("夹具必须是确定的: %d/%d 与 %d/%d", a1, c1, a2, c2)
	}
}

// 评审 R5F 的网格 (中断 3.2~10 秒、p = 0.9 / 0.7 / 0.5、八个工作协程、三个种子, 300 个 URL):
// 把 DNS 超时当中性时, 这些行的成功数是 0 或远低于 BEFORE (例: 3.5 秒、p = 0.9: BEFORE 260、R5F 0)。
// 撤回之后 (BASE 的口径) 每一行成功数、尝试数都与 BEFORE 持平: 别的协程的超时几乎总会打断这一串干净确认。
// 这是这条测试要守住的, 也是变异 "DNS 超时中性" 会让它挂掉的地方。DNS 超时和临时性 DNS 故障各跑一遍。
func TestLossyOutageGridWithEightWorkersNeverBelowBefore(t *testing.T) {
	const n = 300
	for _, o := range []float64{3.2, 3.5, 4, 5, 10} {
		outage := time.Duration(o * float64(time.Second))
		for _, p := range []float64{0.9, 0.7, 0.5} {
			for _, temporary := range []bool{false, true} {
				for seed := uint64(1); seed <= 3; seed++ {
					ok, calls, marked := lossyOutageRun(t, 8, p, seed, outage, n, temporary, false)
					bok, bcalls, _ := lossyOutageRun(t, 8, p, seed, outage, n, temporary, true)
					if ok < bok || calls > bcalls || marked {
						t.Errorf("八个协程 中断 %.1fs p=%.1f 临时故障=%v 种子 %d: 不得比 BEFORE 差: 成功 %d/%d 尝试 %d/%d 记上=%v",
							o, p, temporary, seed, ok, bok, calls, bcalls, marked)
					}
				}
			}
		}
	}
}

// 同一张网格, 一个工作协程。尝试数任何一行都不超过 BEFORE; 成功数 p = 0.5 的行不低于 BEFORE (连续凑出整串干净确认的概率可以忽略)。
// p 高的行里有些低于 BEFORE -- 这是已知的、明说的残余风险, 不是这次撤回带来的: 它就是宽限期设计本来的残余风险
// (干净解析器 p = 1 时中断超过约 3.2 秒, 单个工作协程闭环排空就会丢整条队列, 见 deadHostGrace), 解析器丢包只是让它按概率发生,
// 撤回之后与 BASE 逐项相同 (实施时逐行对过)。八个协程的网格没有这个问题 (上一条)。
func TestLossyOutageGridWithOneWorker(t *testing.T) {
	const n = 300
	below, rows := 0, 0
	for _, o := range []float64{3.2, 3.5, 4, 5, 10} {
		outage := time.Duration(o * float64(time.Second))
		for _, p := range []float64{0.9, 0.7, 0.5} {
			for seed := uint64(1); seed <= 3; seed++ {
				ok, calls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, false)
				bok, bcalls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, true)
				rows++
				t.Logf("W1 中断 %.1fs p=%.1f 种子 %d: 成功 %d (BEFORE %d) 尝试 %d (BEFORE %d)", o, p, seed, ok, bok, calls, bcalls)
				if calls > bcalls {
					t.Errorf("W1 中断 %.1fs p=%.1f 种子 %d: 尝试数不得超过 BEFORE: %d/%d", o, p, seed, calls, bcalls)
				}
				if ok < bok {
					below++
					if p <= 0.5 {
						t.Errorf("W1 中断 %.1fs p=%.1f 种子 %d: p<=0.5 不该低于 BEFORE: 成功 %d/%d", o, p, seed, ok, bok)
					}
				}
			}
		}
	}
	t.Logf("W1 网格 %d 行里成功数低于 BEFORE 的有 %d 行 (已知残余风险, 与 BASE 相同)", rows, below)
}

// 对照: 短的假 NXDOMAIN 中断 (宽限期盖得住的范围, <= 3 秒) 在解析器同时丢包时, 一个工作协程闭环排空与 BEFORE 逐项相等
// ——成功数和真实尝试数都一样, 主机不被记上。
func TestShortLossyOutageStaysLikeBefore(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second} {
		for _, p := range []float64{1.0, 0.9, 0.7} {
			for seed := uint64(1); seed <= 3; seed++ {
				ok, calls, marked := lossyOutageRun(t, 1, p, seed, outage, n, false, false)
				wantOK, wantCalls, _ := lossyOutageRun(t, 1, p, seed, outage, n, false, true)
				if ok != wantOK || calls != wantCalls || marked {
					t.Errorf("中断 %v p=%.1f 种子 %d: 应与 BEFORE 逐项相等 (ok %d/%d, 尝试 %d/%d), 且不记上 (记上=%v)",
						outage, p, seed, ok, wantOK, calls, wantCalls, marked)
				}
			}
		}
	}
}

// lossyDeadRun 是"解析器丢包的真死主机"夹具 (确定版): 一个工作协程在钟上每 5 毫秒到一个请求, 对永久死的主机共 n 个;
// 每次尝试以概率 p 得到干净的 NXDOMAIN, 否则是 DNS 超时。authoritative 为真时把主机登记成目标 (BEFORE)。
func lossyDeadRun(t *testing.T, p float64, seed uint64, n int, authoritative bool) (calls int, sent int64, elapsed time.Duration, dead int) {
	t.Helper()
	const host = "gone.example.test"
	const tick = 5 * time.Millisecond
	draw := newLossyDraw(seed)
	c, rt := newScriptedClient(t, func(h string, k int) error {
		if draw.next() < p {
			return nxdomain(h)
		}
		return timeoutDNSErr(h)
	}, func(cfg *config.Config) {
		if authoritative {
			cfg.Targets = append(cfg.Targets, "http://"+host+"/")
		}
	})
	clk := simulate(c)
	start := clk.Now()
	for i := 0; i < n; i++ {
		clk.Advance(tick)
		_, _ = c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i)))
	}
	return rt.totalCalls(), c.Sent(), clk.Now().Sub(start), c.dead.size()
}

// 明说的权衡 (R5G): 死主机躲在丢包的解析器后面时, 这个主机记不上或很难记上, 花费等于 BEFORE (每个请求付满三次尝试),
// 绝不比 BEFORE 贵 -- 尝试数、Sent、钟上的耗时都不超过 BEFORE。解析器干净 (p = 1) 时仍然记得上、有提速 (对照)。
// 一次干净 NXDOMAIN 都没有 (p = 0) 以及丢包很重的 (p = 0.5、0.3) 凑不出整串干净确认, 恰好等于 BEFORE。
// 这是撤回 R5F "DNS 超时中性" 的代价: R5F 能让 p = 0.9 的死主机只花 BEFORE 的约 1/5, 但同一个改动让丢包解析器上的假中断更危险。
func TestLossyResolverDeadHostCostsAtMostWhatBeforeCosts(t *testing.T) {
	const n = 200
	rows := []struct {
		p       float64
		exact   bool // 记不上, 与 BEFORE 逐项相等
		speedup bool // 记得上, 尝试数 <= 120 (BEFORE 是 600)
	}{
		{1.0, false, true}, {0.97, false, false}, {0.9, false, false}, {0.7, false, false},
		{0.5, true, false}, {0.3, true, false}, {0.0, true, false},
	}
	for _, row := range rows {
		for seed := uint64(1); seed <= 5; seed++ {
			calls, sent, el, dead := lossyDeadRun(t, row.p, seed, n, false)
			bCalls, bSent, bEl, _ := lossyDeadRun(t, row.p, seed, n, true)
			if bCalls != 3*n {
				t.Fatalf("测试前提不成立: BEFORE 应是每个请求三次尝试 = %d, 实际 %d", 3*n, bCalls)
			}
			t.Logf("p=%.2f 种子 %d: 尝试 %d (BEFORE %d), Sent %d (BEFORE %d), 钟上 %.1fs (BEFORE %.1fs), 名单 %d",
				row.p, seed, calls, bCalls, sent, bSent, el.Seconds(), bEl.Seconds(), dead)
			if calls > bCalls || sent > bSent || el > bEl {
				t.Errorf("p=%.2f 种子 %d: 不得比 BEFORE 差: 尝试 %d/%d Sent %d/%d 耗时 %v/%v", row.p, seed, calls, bCalls, sent, bSent, el, bEl)
			}
			if row.exact && (calls != bCalls || sent != bSent || dead != 0) {
				t.Errorf("p=%.2f 种子 %d: 应记不上、与 BEFORE 逐项相等: 尝试 %d/%d Sent %d/%d 名单 %d", row.p, seed, calls, bCalls, sent, bSent, dead)
			}
			if row.speedup && (calls > 120 || dead == 0) {
				t.Errorf("p=%.2f 种子 %d: 干净的解析器上死主机应记得上、有提速: 尝试 %d 名单 %d", row.p, seed, calls, dead)
			}
		}
	}
}

// 把 DNS 超时 / 临时性 DNS 故障当成"证据断了"钉死 (R5G): 嫌疑记录在这样的请求之后作废, 宽限期重新计。
// 即便上一次确认已经跨过宽限期, 紧接着一次干净的 NXDOMAIN 完整确认也只是重新成为嫌疑、不能立刻记上;
// 只有再隔一个宽限期的又一次干净确认才记上。
// 各种形状的"不干净"请求都要覆盖: 全是超时 / 临时故障、NXDOMAIN 夹着超时 (最后一次是超时)、
// 先拒绝连接后超时 (最后一次是 DNS 层错误, 评审的变异 "只看最后一次尝试" 对应的形状)、先超时后拒绝连接,
// 以及拒绝连接 (对照)。
func TestDNSTimeoutOrTemporaryFailureClearsTheSuspect(t *testing.T) {
	const host = "sus.example.test"
	const (
		modeNX = iota
		modeTimeout
		modeTemporary
		modeNXNXTimeout
		modeRefusedNXTimeout
		modeNXTimeoutRefused
		modeRefused
	)
	cases := []struct {
		name string
		mode int32
	}{
		{"DNS 超时", modeTimeout},
		{"DNS 临时故障", modeTemporary},
		{"NX NX 超时", modeNXNXTimeout},
		{"拒绝连接 NX 超时 (最后一次是 DNS 层错误)", modeRefusedNXTimeout},
		{"NX 超时 拒绝连接", modeNXTimeoutRefused},
		{"拒绝连接 (对照)", modeRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mode atomic.Int32
			var k atomic.Int32
			c, _ := newScriptedClient(t, func(h string, n int) error {
				if h != host {
					return nil
				}
				switch mode.Load() {
				case modeNX:
					return nxdomain(h)
				case modeTimeout:
					return timeoutDNSErr(h)
				case modeTemporary:
					return temporaryDNSErr(h)
				case modeNXNXTimeout:
					if k.Add(1)%3 == 0 {
						return timeoutDNSErr(h)
					}
					return nxdomain(h)
				case modeRefusedNXTimeout:
					switch k.Add(1) % 3 {
					case 1:
						return refusedErr()
					case 2:
						return nxdomain(h)
					}
					return timeoutDNSErr(h)
				case modeNXTimeoutRefused:
					switch k.Add(1) % 3 {
					case 1:
						return nxdomain(h)
					case 2:
						return timeoutDNSErr(h)
					}
					return refusedErr()
				default:
					return refusedErr()
				}
			}, nil)
			clk := simulate(c)
			do := func() error {
				_, err := c.Do(t.Context(), getReq("http://"+host+"/x"))
				return err
			}

			mode.Store(modeNX)
			if err := do(); err == nil || !isSuspect(&c.dead, host) {
				t.Fatalf("第一次确认应让它成为嫌疑: %v", err)
			}
			clk.Advance(deadHostGrace) // 换作原来的嫌疑记录, 下一次干净确认就该记上了

			mode.Store(tc.mode)
			k.Store(0)
			if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) {
				t.Fatalf("这个请求应以真实的传输错误失败: %v", err)
			}
			if isSuspect(&c.dead, host) || c.dead.sn.Load() != 0 {
				t.Fatalf("不是\"每次尝试都是干净的 NXDOMAIN\"的请求之后嫌疑记录应作废: suspect=%v sn=%d", isSuspect(&c.dead, host), c.dead.sn.Load())
			}
			if c.dead.size() != 0 {
				t.Fatal("这样的请求自己不该把主机记上")
			}

			// 宽限期重新计: 隔了宽限期的干净确认只是重新成为嫌疑
			clk.Advance(deadHostGrace)
			mode.Store(modeNX)
			if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) || c.dead.has(host) || !isSuspect(&c.dead, host) {
				t.Fatalf("嫌疑作废之后的第一次干净确认应只是重新成为嫌疑: err=%v dead=%v suspect=%v", err, c.dead.has(host), isSuspect(&c.dead, host))
			}
			// 再隔一个宽限期的又一次干净确认才记上
			clk.Advance(deadHostGrace)
			if err := do(); err == nil || !c.dead.has(host) {
				t.Fatalf("再隔一个宽限期的干净确认应记上: err=%v dead=%v", err, c.dead.has(host))
			}
		})
	}
}
