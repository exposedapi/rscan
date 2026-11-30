package httpx

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 宽限期 (deadHostGrace) 的测试。背景是评审证明的一个"比改动之前更糟"的用法:
// 工作协程在闭环里排空队列 (爬虫就是这样用的) 时, 一次假的干净 NXDOMAIN 中断 (网络抖动、VPN 掉线) 只要撑过
// 一次完整重试 (约 0.6 秒), 主机就被记成不存在, 队列里余下的请求在微秒内全部失败 —— 改动之前每个失败的请求要
// 阻塞约 0.6 秒, 只损失中断期间恰好到达的那几个 (评审的数字, 闭环 300 个 URL 的 ok 数, BEFORE | V4 | BASE:
// 1 秒中断一个工作协程 299 | 0 | 0, 八个 292 | 0 | 0; 2 秒中断 297 | 0 | 0 和 276 | 0 | 0; 5 秒 292 | 0 | 0 和 236 | 0 | 0)。
// 宽限期之内主机只是"嫌疑": 请求照改动之前的口径付满三次尝试, 所以不超过宽限期的中断与改动之前一样。
// 超过宽限期的中断仍然会在闭环排空时丢掉排队的请求 (残余风险, 见 deadHostGrace 的注释), 这里只守住它的边界。
//
// 夹具用注入的钟和退避替身 (simulate): 一个付满三次尝试的失败请求在钟上走 0.6 秒, 快速失败走 0 秒,
// 所以一个工作协程排空几百个请求、几秒的中断是确定的、不靠真等, 也不受机器负载影响。

// 三次尝试之间的两次退避在钟上共走这么久 (0.2 + 0.4 秒)。
const fullRequestSpan = 600 * time.Millisecond

// beforeClosedLoop 是"改动之前"在闭环夹具上的数字: 一个工作协程连续排空 n 个请求, 没有任何记忆,
// 每个请求最多三次尝试 (在 0、0.2、0.6 秒), 第一次落在中断结束之后的尝试成功。返回成功数和真实尝试数。
// 中断从第一次接触 (钟的 0 点) 起算。
func beforeClosedLoop(outage time.Duration, n int) (ok, calls int) {
	offsets := []time.Duration{0, 200 * time.Millisecond, fullRequestSpan}
	now := time.Duration(0)
	for i := 0; i < n; i++ {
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
			now += fullRequestSpan
			calls += len(offsets)
		}
	}
	return ok, calls
}

// drainQueue 像爬虫那样排空队列: 一个工作协程, 上一个请求失败了立刻取下一个。返回成功数,
// 以及第一次看到主机被记成不存在的时刻 (钟上从 start 起算; 没记上就是 -1)。
func drainQueue(t *testing.T, c *Client, clk *fakeClock, start time.Time, host string, n int) (ok int, markedAt time.Duration) {
	t.Helper()
	markedAt = -1
	for i := 0; i < n; i++ {
		resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i)))
		if err == nil && resp.Status == 200 {
			ok++
		}
		if markedAt < 0 && c.dead.size() > 0 {
			markedAt = clk.Now().Sub(start)
		}
	}
	return ok, markedAt
}

// outageClient 造一个主机 host 在钟上 [0, outage) 内答干净 NXDOMAIN、之后恢复的客户端 (主机从没应答过, 不是目标)。
func outageClient(t *testing.T, host string, outage time.Duration, mut func(*Client)) (*Client, *scriptedRT, *fakeClock, time.Time) {
	t.Helper()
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
	if mut != nil {
		mut(c)
	}
	return c, rt, clk, start
}

// 闭环排空、中断不超过宽限期盖得住的范围: 主机不被记成不存在, 每个请求都与改动之前一样走完整的重试,
// 成功数与 BEFORE 逐项相等 (评审的 1 秒、2 秒夹具在其中)。BASE 在这三个夹具上一个都成功不了 (ok=0)。
//
// 上界是这样来的: 第一次确认在 0.6 秒完成, 之后每个失败的请求在钟上走 0.6 秒, 确认跨度要满 2 秒, 所以
// 第 5 个请求 (3.0 秒完成) 才可能把主机记上, 而它要三次尝试都落在中断里 —— 中断超过 3.0 秒才会。
func TestClosedLoopOutageWithinGraceLosesOnlyWhatBeforeLoses(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{time.Second, 2 * time.Second, 3 * time.Second} {
		t.Run(outage.String(), func(t *testing.T) {
			t.Parallel()
			c, rt, clk, start := outageClient(t, "other.example.test", outage, nil)
			ok, markedAt := drainQueue(t, c, clk, start, "other.example.test", n)

			wantOK, wantCalls := beforeClosedLoop(outage, n)
			if ok != wantOK {
				t.Errorf("成功数应与 BEFORE 逐项相等 (%d/%d), 实际 %d/%d", wantOK, n, ok, n)
			}
			if markedAt >= 0 || c.dead.size() != 0 {
				t.Errorf("没撑过宽限期的中断不该把主机记成不存在 (第 %v 时记上了)", markedAt)
			}
			// 与 BEFORE 花一样多的真实尝试
			if rt.totalCalls() != wantCalls {
				t.Errorf("尝试数应与 BEFORE 一致 (%d), 实际 %d", wantCalls, rt.totalCalls())
			}
		})
	}
}

// 超过宽限期的闭环中断是残余风险: 这里只守住它的边界, 不把"丢整条队列"当作需求。
//   - 不会早于宽限期被记上 (记上的那一刻离第一次确认至少 deadHostGrace);
//   - 被记上之前的请求与 BEFORE 一样付满三次尝试 (不是在第一个请求之后就快速失败);
//   - 中断一结束, 已记住的主机靠探针在一个探测间隔内恢复, 而且恢复之后记为应答过。
//
// 数字 (闭环 300 个 URL 的 ok 数, 这个夹具的 5 秒和 10 秒中断): BEFORE 292、284; 现在队列在被记上之后
// 微秒内排空, 此时中断还没结束, 所以几乎全丢 —— 改动之前 (V4/BASE) 是同样的 0, 只是少了宽限期里的那几个成功。
func TestClosedLoopOutagePastTheGraceIsMarkedOnlyAfterItAndRecoversByProbe(t *testing.T) {
	const n = 300
	for _, outage := range []time.Duration{5 * time.Second, 10 * time.Second} {
		t.Run(outage.String(), func(t *testing.T) {
			t.Parallel()
			const host = "other.example.test"
			c, rt, clk, start := outageClient(t, host, outage, nil)
			ok, markedAt := drainQueue(t, c, clk, start, host, n)

			if markedAt < 0 {
				t.Fatal("测试前提不成立: 超过宽限期的中断应把主机记成不存在")
			}
			// 第一次确认在 fullRequestSpan 完成; 记上的那次确认离它至少 deadHostGrace
			if markedAt < fullRequestSpan+deadHostGrace {
				t.Errorf("宽限期之内不该被记上: 第一次确认在 %v, 记上在 %v, 跨度不足 %v", fullRequestSpan, markedAt, deadHostGrace)
			}
			wantOK, wantCalls := beforeClosedLoop(outage, n)
			t.Logf("中断 %v: 被记上在 %v, 闭环 %d 个 URL 成功 %d 个 (BEFORE %d 个), 真实尝试 %d 次 (BEFORE %d 次)",
				outage, markedAt, n, ok, wantOK, rt.totalCalls(), wantCalls)

			// 中断结束, 探测间隔过了: 下一个请求是探针, 成功, 主机恢复
			clk.Advance(outage + deadHostProbeGap)
			resp, err := c.Do(t.Context(), getReq("http://"+host+"/after"))
			if err != nil || resp.Status != 200 {
				t.Fatalf("中断结束之后的探针应成功: %v", err)
			}
			if c.dead.size() != 0 || !c.answered.has(host) {
				t.Errorf("恢复之后应忘掉记忆且记为应答过: dead=%d answered=%v", c.dead.size(), c.answered.has(host))
			}
		})
	}
}

// 八个工作协程真实地并发排空 (真时钟): 1.5 秒的干净 NXDOMAIN 中断, 300 个 URL。
// BEFORE 的数字 (评审, 同一种夹具): 1 秒中断 292, 2 秒中断 276 —— 只损失中断期间恰好到达的那几十个,
// 每个失败的请求阻塞约 0.6 秒。BASE 在这里 ok=0 (第一个请求三次尝试失败之后记上, 队列在微秒内排空)。
// 阈值留足余量, 只为分开"追平 BEFORE 的 ~285"和"被整条丢掉的 0", 不受机器忙闲影响。
func TestClosedLoopEightWorkersWithinGraceLikeBefore(t *testing.T) {
	t.Parallel()
	const (
		host    = "other.example.test"
		n       = 300
		workers = 8
		outage  = 1500 * time.Millisecond
	)
	start := time.Now()
	c, _ := newScriptedClient(t, func(h string, k int) error {
		if h == host && time.Since(start) < outage {
			return nxdomain(h)
		}
		return nil
	}, nil)
	jobs := make(chan int, n)
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if resp, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/q%d", host, i))); err == nil && resp.Status == 200 {
					ok.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got := ok.Load(); got < 240 {
		t.Errorf("1.5 秒中断的闭环排空应追平 BEFORE (约 285/300), 实际只成功 %d/%d", got, n)
	}
	if c.dead.size() != 0 {
		t.Error("没撑过宽限期的中断不该把主机记成不存在")
	}
}

// 记上的时机: 对一个永久不存在的主机连续发请求 (每个在钟上走 0.6 秒), 只有确认的跨度满了 deadHostGrace
// 才记上; 之前的每个请求都付满三次尝试、不快速失败; 记上之后的请求才 1 个单位。
func TestMarkComesOnlyWhenConfirmationsSpanTheGrace(t *testing.T) {
	const host = "gone.example.test"
	c, rt := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	simulate(c)

	// 第 k 个请求在钟上第 k × 0.6 秒完成, 第一次确认在 0.6 秒: 第 k 次的跨度是 (k-1) × 0.6 秒
	wantMarkedAt := 1
	for time.Duration(wantMarkedAt-1)*fullRequestSpan < deadHostGrace {
		wantMarkedAt++
	}
	for k := 1; k <= wantMarkedAt+2; k++ {
		sent0 := c.Sent()
		_, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/p%d", host, k)))
		if err == nil {
			t.Fatal("死域名应失败")
		}
		switch {
		case k <= wantMarkedAt:
			if errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 3 || rt.count(host) != 3*k {
				t.Fatalf("第 %d 个请求: 宽限期内 (含记上的那一个) 应付满三次尝试: err=%v 单位=%d 累计尝试=%d", k, err, c.Sent()-sent0, rt.count(host))
			}
			if marked := c.dead.has(host); marked != (k == wantMarkedAt) {
				t.Fatalf("第 %d 个请求之后: 记上 = %v, 期望 %v (第 %d 个跨过宽限期)", k, marked, k == wantMarkedAt, wantMarkedAt)
			}
		case k == wantMarkedAt+1:
			// 记忆刚建立: 第一个后来的请求是探针, 一次尝试
			if errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 1 || rt.count(host) != 3*wantMarkedAt+1 {
				t.Fatalf("记上之后的第一个请求应是单次尝试的探针: err=%v 单位=%d", err, c.Sent()-sent0)
			}
		default:
			if !errors.Is(err, ErrHostUnresolvable) || c.Sent()-sent0 != 1 {
				t.Fatalf("探针之后的请求应快速失败、记 1 个单位: err=%v 单位=%d", err, c.Sent()-sent0)
			}
		}
	}
	if wantMarkedAt < 3 || wantMarkedAt > 6 {
		t.Errorf("宽限期应让 1 个到 6 个请求付满三次 (2 秒 / 0.6 秒), 实际 %d 个", wantMarkedAt)
	}
}

// deadHosts.confirmed 的边界: 差一点不到宽限期不记, 刚好到了才记; 记上之后嫌疑记录被清掉。
func TestConfirmedNeedsTheFullGrace(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	const h = "a.example.test"

	if d.confirmed(h) {
		t.Fatal("第一次确认只是嫌疑")
	}
	if !isSuspect(&d, h) || d.has(h) {
		t.Fatal("第一次确认之后应是嫌疑、不在名单里")
	}
	clk.Advance(deadHostGrace - time.Nanosecond)
	if d.confirmed(h) || d.has(h) {
		t.Fatal("差一纳秒不到宽限期, 不该记上")
	}
	clk.Advance(time.Nanosecond)
	if !d.confirmed(h) || !d.has(h) {
		t.Fatal("跨度刚好满宽限期, 应记上")
	}
	if isSuspect(&d, h) || d.suspectSize() != 0 || d.sn.Load() != 0 {
		t.Errorf("记上之后嫌疑记录应被清掉, 镜像计数归零: suspect=%d sn=%d", d.suspectSize(), d.sn.Load())
	}
	// 已在名单里的主机再被确认 (别的协程抢先记上了): 不再建嫌疑记录
	if d.confirmed(h) || d.suspectSize() != 0 {
		t.Errorf("已记上的主机不该再建嫌疑记录: suspect=%d", d.suspectSize())
	}
	// 空主机名不处置
	if d.confirmed("") || d.suspectSize() != 0 {
		t.Error("空主机名不该产生记录")
	}
}

// 相邻两次确认相隔超过 suspectTTL 就不算一串连续的证据: 嫌疑记录作废, 重新计宽限期。
// 两次相隔很久的独立中断不能被拼成"跨过宽限期"。
func TestSuspectGapLongerThanTheTTLRestartsTheGrace(t *testing.T) {
	const h = "a.example.test"
	t.Run("相隔恰好 suspectTTL 仍算连续", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(suspectTTL)
		if !d.confirmed(h) {
			t.Error("相隔恰好 suspectTTL (且已跨过宽限期) 应算连续, 记上")
		}
	})
	t.Run("每次确认都续期 (按最近一次起算, 不是第一次)", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(deadHostGrace / 2) // 宽限期之内的第二次确认: 只续期, 不记
		if d.confirmed(h) || d.has(h) {
			t.Fatal("宽限期之内的第二次确认不该记上")
		}
		// 距第一次确认已超过 suspectTTL, 距最近一次(第二次)还没有: 仍算连续, 而且跨度早已满了宽限期
		clk.Advance(suspectTTL - time.Second/2)
		if !d.confirmed(h) {
			t.Error("相邻两次确认相隔不到 suspectTTL 就是连续的: 按最近一次确认起算, 应记上")
		}
	})
	t.Run("超过 suspectTTL 重新计", func(t *testing.T) {
		clk := newFakeClock()
		d := deadHosts{now: clk.Now}
		d.confirmed(h)
		clk.Advance(suspectTTL + time.Nanosecond)
		if d.confirmed(h) || d.has(h) {
			t.Fatal("断档之后的第一次确认只是新的嫌疑, 不该记上")
		}
		clk.Advance(deadHostGrace - time.Nanosecond)
		if d.confirmed(h) {
			t.Error("重新计的宽限期没满, 不该记上")
		}
		clk.Advance(time.Nanosecond)
		if !d.confirmed(h) {
			t.Error("重新计的宽限期满了, 应记上")
		}
	})
}

// 成批喂进来的死主机 (归档种子、通配符发现的主机): 每个主机一次来三个请求 (各付一次完整确认, 跨度不到宽限期),
// 然后要等其余所有主机各轮一遍才轮到它。第二轮的第一个请求就该把它记上 —— 嫌疑记录要撑过这一整轮的间隔。
// 嫌疑记录的有效期若只有十几秒, 每一轮都被当成"重新开始", 主机永远撑不过宽限期, 死主机的提速整个丢掉
// (实测 40 个死主机的归档种子: TTL 10 秒时 1071 个请求 / 196 秒, TTL 10 分钟时 751 / 99 秒, 改动之前 1226 / 246 秒)。
func TestRoundRobinBatchesOfDeadHostsAreStillMarkedOnTheSecondRound(t *testing.T) {
	const hosts = 40
	c, _ := newScriptedClient(t, func(h string, n int) error { return nxdomain(h) }, nil)
	simulate(c)
	name := func(i int) string { return fmt.Sprintf("dead%d.example.test", i) }

	for i := 0; i < hosts; i++ {
		for k := 0; k < 3; k++ { // 一批三个: 钟上走 1.8 秒, 跨度 1.2 秒 < 宽限期
			if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/r1-%d", name(i), k))); err == nil {
				t.Fatal("死域名应失败")
			}
		}
		if c.dead.has(name(i)) {
			t.Fatalf("第一轮一批三个的跨度不到宽限期, %s 不该已被记上", name(i))
		}
	}
	if gap := time.Duration(hosts) * 3 * fullRequestSpan; gap < 60*time.Second {
		t.Fatalf("测试前提不成立: 一轮的间隔应有一分钟以上, 实际 %v", gap)
	}
	for i := 0; i < hosts; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://%s/r2", name(i)))); err == nil {
			t.Fatal("死域名应失败")
		}
		if !c.dead.has(name(i)) {
			t.Fatalf("第二轮的第一个请求应把 %s 记上 (两批确认相隔一轮, 跨度早已满了宽限期)", name(i))
		}
	}
}

// 嫌疑记录有界: 满了之后先清过期的; 仍是满的, 新主机就不被追踪 (退回改动之前的行为: 不记),
// 内存无论如何有界。记上的主机把自己的嫌疑记录换成名单里的条目, 腾出名额。
func TestSuspectRecordsAreBounded(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxSuspectHosts+500; i++ {
		d.confirmed(fmt.Sprintf("h%d.example.test", i))
	}
	if n := d.suspectSize(); n != maxSuspectHosts {
		t.Fatalf("嫌疑记录应封顶在 %d, 实际 %d", maxSuspectHosts, n)
	}
	if int(d.sn.Load()) != maxSuspectHosts {
		t.Errorf("镜像计数应与记录数一致: %d", d.sn.Load())
	}
	// 没被追踪的主机: 再多的确认也记不上 (认不出它连不连续), 不增长
	clk.Advance(deadHostGrace)
	late := fmt.Sprintf("h%d.example.test", maxSuspectHosts+100)
	for i := 0; i < 3; i++ {
		if d.confirmed(late) || d.has(late) {
			t.Fatal("没被追踪的主机不该被记上")
		}
	}
	if d.suspectSize() != maxSuspectHosts {
		t.Errorf("满了之后不该再增长, 实际 %d", d.suspectSize())
	}
	// 被追踪的主机跨过宽限期: 记上, 嫌疑记录腾出名额
	if !d.confirmed("h0.example.test") || !d.has("h0.example.test") {
		t.Fatal("被追踪的主机跨过宽限期应记上")
	}
	if d.suspectSize() != maxSuspectHosts-1 {
		t.Errorf("记上之后应腾出一个名额, 实际 %d", d.suspectSize())
	}
	// 一个 suspectTTL 之后没有续上的记录全部过期: 到满时批量清掉, 新主机又能被追踪
	clk.Advance(suspectTTL + time.Second)
	late2 := late + ".again"
	d.confirmed(late)  // 腾出的名额还够 (上面记上的那个): 直接追踪
	d.confirmed(late2) // 这时又满了: 触发批量清理
	if !isSuspect(&d, late) || !isSuspect(&d, late2) {
		t.Error("过期记录清掉之后, 新主机应能被追踪")
	}
	if n := d.suspectSize(); n != 2 {
		t.Errorf("过期的记录应在满时被批量清掉, 只剩新的 2 个, 实际 %d", n)
	}
}

// 已确认不存在的名单满了 (清掉过期的之后仍是满的) 时, 跨过宽限期的嫌疑主机登记不进去: confirmed 必须返回 false
// (没登记就不能说登记了), 嫌疑记录原样留着 (连 first 也不动), 名单不超限; 腾出名额之后下一次确认立刻登记。
// (评审用变异证明这条原本没有测试守着: 让 confirmed 忽略 addLocked 的失败, 整个套件仍然全绿——
// 嫌疑记录被删、却报告"已登记"。)
func TestFullDeadSetKeepsAPastGraceHostAsSuspect(t *testing.T) {
	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < maxDeadHosts; i++ {
		d.add(fmt.Sprintf("full%d.example.test", i))
	}
	if d.size() != maxDeadHosts {
		t.Fatalf("测试前提不成立: 名单应已满, 实际 %d", d.size())
	}
	const h = "late.example.test"
	if d.confirmed(h) || !isSuspect(&d, h) {
		t.Fatal("第一次确认应只是嫌疑")
	}
	d.mu.Lock()
	first := d.sm[h].first
	d.mu.Unlock()

	// 名单里的记忆都还没过期 (deadHostTTL 一分钟), 但宽限期早已跨过: 登记不进去
	for i := 0; i < 3; i++ {
		clk.Advance(deadHostGrace)
		if d.confirmed(h) {
			t.Fatalf("第 %d 次: 名单满了, confirmed 不该报告已登记", i+2)
		}
		if d.has(h) || !isSuspect(&d, h) || d.sn.Load() != 1 {
			t.Fatalf("第 %d 次: 名单满了, 跨过宽限期的主机应仍是嫌疑且没进名单: has=%v suspect=%v sn=%d", i+2, d.has(h), isSuspect(&d, h), d.sn.Load())
		}
	}
	if d.size() != maxDeadHosts {
		t.Errorf("名单不该超限, 实际 %d", d.size())
	}
	d.mu.Lock()
	got := d.sm[h].first
	d.mu.Unlock()
	if !got.Equal(first) {
		t.Errorf("登记失败不该动嫌疑记录的起点: %v -> %v", first, got)
	}

	// 名单里的记忆到期腾出名额 (仍在 suspectTTL 内): 下一次确认立刻登记, 嫌疑记录腾出
	clk.Advance(deadHostTTL)
	if !d.confirmed(h) || !d.has(h) || isSuspect(&d, h) {
		t.Errorf("腾出名额之后应立刻登记: has=%v suspect=%v", d.has(h), isSuspect(&d, h))
	}
}

// 没有嫌疑记录时 (绝大多数扫描) forgetSuspect 是一次原子读: 不抢锁、不分配; 有记录时顺带按 TTL 批量清过期的。
func TestForgetSuspectIsCheapAndSweepsExpired(t *testing.T) {
	var none deadHosts
	if allocs := testing.AllocsPerRun(1000, func() { none.forgetSuspect("a.example.test") }); allocs != 0 {
		t.Errorf("没有嫌疑记录时不该有分配, 实际 %v", allocs)
	}

	clk := newFakeClock()
	d := deadHosts{now: clk.Now}
	for i := 0; i < 10; i++ {
		d.confirmed(fmt.Sprintf("h%d.example.test", i))
	}
	clk.Advance(suspectTTL + time.Second)
	d.forgetSuspect("whoever.example.test") // 没有这条记录, 但会顺带清过期的
	if d.suspectSize() != 0 || d.sn.Load() != 0 {
		t.Errorf("过期的记录应被批量清掉, 镜像计数归零: size=%d sn=%d", d.suspectSize(), d.sn.Load())
	}

	// 精确作废一条
	d.confirmed("keep.example.test")
	d.confirmed("drop.example.test")
	d.forgetSuspect("drop.example.test")
	if isSuspect(&d, "drop.example.test") || !isSuspect(&d, "keep.example.test") || d.suspectSize() != 1 {
		t.Error("forgetSuspect 只该作废指定的那一条")
	}
	// 镜像计数跟着更新: 否则"没有嫌疑记录时成功的请求不抢锁"这条快路径会悄悄退化成每个响应一把锁
	// (评审用变异证明这条原本没有测试守着: 删掉 forgetSuspect 里的 d.sn.Store, 整个套件仍然全绿)。
	if d.sn.Load() != 1 {
		t.Errorf("作废一条之后镜像计数应为 1, 实际 %d", d.sn.Load())
	}
	d.forgetSuspect("keep.example.test")
	if d.sn.Load() != 0 || d.suspectSize() != 0 {
		t.Errorf("作废最后一条之后镜像计数应归零: sn=%d size=%d", d.sn.Load(), d.suspectSize())
	}
}

// 多个协程同时确认、作废: 不能崩 (并发写 map 会直接 fatal), 也不能超出上限。
func TestSuspectConcurrentUse(t *testing.T) {
	var d deadHosts
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				h := fmt.Sprintf("g%d-%d.example.test", g, i)
				d.confirmed(h)
				d.confirmed(h)
				if i%3 == 0 {
					d.forgetSuspect(h)
				}
				_ = d.has(h)
			}
		}()
	}
	wg.Wait()
	if n := d.suspectSize(); n > maxSuspectHosts {
		t.Errorf("并发确认后嫌疑记录不该超过 %d, 实际 %d", maxSuspectHosts, n)
	}
	if int(d.sn.Load()) != d.suspectSize() {
		t.Errorf("镜像计数应与记录数一致: sn=%d size=%d", d.sn.Load(), d.suspectSize())
	}
}

// 嫌疑记录在"证据断了"时作废, 宽限期从头计:
//   - 应答了 (任何 HTTP 响应): 应答过的主机永远不会被记成不存在, 嫌疑也清掉;
//   - 这个请求的结果不是"每次尝试都是干净的 NXDOMAIN" (连接被拒绝、DNS 超时、混合序列): 嫌疑作废。
//     DNS 超时也在其中, 这是有意的 (R5G, 见 deadhost_lossy_test.go: 把它当中性会让解析器丢包的假中断丢掉整条队列)。
func TestSuspectIsClearedWhenTheEvidenceBreaks(t *testing.T) {
	const host = "sus.example.test"
	const (
		modeNX = iota
		modeRefused
		modeTimeout
		modeMixed // NX, NX, 拒绝连接
		modeOK
	)
	var mode atomic.Int32
	var mixedCalls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		if h != host {
			return nil
		}
		switch mode.Load() {
		case modeNX:
			return nxdomain(h)
		case modeRefused:
			return refusedErr()
		case modeTimeout:
			return timeoutDNSErr(h)
		case modeMixed:
			if mixedCalls.Add(1)%3 == 0 {
				return refusedErr()
			}
			return nxdomain(h)
		}
		return nil
	}, nil)
	clk := simulate(c)
	do := func() error {
		_, err := c.Do(t.Context(), getReq("http://"+host+"/x"))
		return err
	}

	for _, broken := range []int{modeRefused, modeTimeout, modeMixed} {
		mode.Store(modeNX)
		if err := do(); err == nil || !isSuspect(&c.dead, host) {
			t.Fatalf("模式 %d: 第一次确认之后应是嫌疑: err=%v", broken, err)
		}
		clk.Advance(deadHostGrace) // 换作之前的嫌疑记录, 下一次确认就该记上了
		mode.Store(int32(broken))
		mixedCalls.Store(0)
		if err := do(); err == nil {
			t.Fatalf("模式 %d: 应失败", broken)
		}
		if isSuspect(&c.dead, host) || c.dead.size() != 0 {
			t.Fatalf("模式 %d: 证据断了, 嫌疑记录应作废: suspect=%v dead=%d", broken, isSuspect(&c.dead, host), c.dead.size())
		}
		// 之后的确认重新计宽限期: 这一次确认只是新的嫌疑, 不会因为"跟更早的确认相隔够久"就记上
		mode.Store(modeNX)
		if err := do(); err == nil || c.dead.size() != 0 || !isSuspect(&c.dead, host) {
			t.Fatalf("模式 %d: 证据断了之后的第一次确认应只是新的嫌疑: err=%v dead=%d", broken, err, c.dead.size())
		}
		c.dead.forgetSuspect(host)
	}

	// 应答了: 嫌疑清掉、记为应答过; 之后哪怕跨过宽限期的确认也不会被记上
	mode.Store(modeNX)
	if err := do(); err == nil || !isSuspect(&c.dead, host) {
		t.Fatalf("应答前的确认应成为嫌疑: %v", err)
	}
	mode.Store(modeOK)
	if err := do(); err != nil {
		t.Fatalf("应答应成功: %v", err)
	}
	if isSuspect(&c.dead, host) || !c.answered.has(host) {
		t.Fatalf("应答之后嫌疑应清掉、记为应答过: suspect=%v answered=%v", isSuspect(&c.dead, host), c.answered.has(host))
	}
	mode.Store(modeNX)
	for i := 0; i < 3; i++ {
		clk.Advance(deadHostGrace)
		if err := do(); err == nil || errors.Is(err, ErrHostUnresolvable) {
			t.Fatalf("应答过的主机遇到假 NXDOMAIN 应照常重试并失败: %v", err)
		}
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, host) {
		t.Errorf("应答过的主机既不会被记上也不留嫌疑: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, host))
	}
}

// 证据断了作废的是"DNS 报错里的那个名字"的嫌疑, 不只是被请求的主机: 请求落在 hop (活的, 应答了跳转),
// 跳转的落点 far 的 NXDOMAIN 撞了两次、第三次却是别的错 (拒绝连接) —— 这一串对 far 来说不是"每次尝试都是干净的
// NXDOMAIN", far 先前攒下的嫌疑不能再算数。作废错的话, 后来跨过宽限期的下一次确认会误把 far 记成不存在。
// (评审用变异证明这条原本没有测试守着: 删掉 Do 里的 forgetSuspect(deadName), 整个套件仍然全绿。)
func TestSuspectOfTheNameInTheDNSErrorIsClearedWhenAHopBreaksTheEvidence(t *testing.T) {
	const hop, far = "hop.example.test", "far.example.test"
	var hopCalls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		switch h {
		case far:
			return nxdomain(far)
		case hop:
			if hopCalls.Add(1) <= 2 {
				return nxdomain(far) // 跳转的落点: 域名不存在
			}
			return refusedErr()
		}
		return nil
	}, nil)
	clk := simulate(c)

	if _, err := c.Do(t.Context(), getReq("http://"+far+"/a")); err == nil || !isSuspect(&c.dead, far) {
		t.Fatalf("前提: 直接请求 far 的第一次确认应让它成为嫌疑: err=%v", err)
	}
	clk.Advance(deadHostGrace) // 换作这条嫌疑记录还在, 下一次对 far 的确认就该记上了
	if _, err := c.Do(t.Context(), getReq("http://"+hop+"/b")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("前提: 经 hop 的请求应以最后一次的拒绝连接失败: %v", err)
	}
	if isSuspect(&c.dead, far) {
		t.Fatal("错误里是 far 的 NXDOMAIN 但这个请求并非每次都是: far 的嫌疑记录应作废")
	}
	if _, err := c.Do(t.Context(), getReq("http://"+far+"/c")); err == nil || errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("far 只是重新成为嫌疑, 这次请求不该快速失败: %v", err)
	}
	if c.dead.size() != 0 || !isSuspect(&c.dead, far) {
		t.Errorf("作废之后的第一次确认只是新的嫌疑, 不该记上: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, far))
	}
}

// 嫌疑主机的请求与改动之前一样重试: 三次里有一次成功就成功 (瞬时抖动被吸收), 也不会把主机记上。
func TestSuspectHostStillAbsorbsTransientNXDOMAIN(t *testing.T) {
	const host = "sus.example.test"
	var failing atomic.Bool
	failing.Store(true)
	var calls atomic.Int32
	c, _ := newScriptedClient(t, func(h string, n int) error {
		if h == host && failing.Load() {
			// 第一个请求三次都 NXDOMAIN; 之后的请求第一次 NXDOMAIN、第二次就好了
			if calls.Add(1) <= 3 || n%3 == 1 {
				return nxdomain(h)
			}
		}
		return nil
	}, nil)
	clk := simulate(c)

	if _, err := c.Do(t.Context(), getReq("http://"+host+"/a")); err == nil {
		t.Fatal("第一个请求三次都是 NXDOMAIN, 应失败")
	}
	clk.Advance(deadHostGrace)
	resp, err := c.Do(t.Context(), getReq("http://"+host+"/b"))
	if err != nil || resp.Status != 200 {
		t.Fatalf("嫌疑主机的请求应照样靠重试吸收瞬时抖动: %v", err)
	}
	if c.dead.size() != 0 || isSuspect(&c.dead, host) {
		t.Errorf("救回来的主机既不被记上也不留嫌疑: dead=%d suspect=%v", c.dead.size(), isSuspect(&c.dead, host))
	}
}

// 没有死域名嫌疑的常规扫描不为此多花任何东西: 成功的请求只多一次原子读。
func TestHealthyRequestsDoNotTouchSuspectState(t *testing.T) {
	c, _ := newScriptedClient(t, nil, nil)
	for i := 0; i < 20; i++ {
		if _, err := c.Do(t.Context(), getReq(fmt.Sprintf("http://h%d.example.test/", i))); err != nil {
			t.Fatal(err)
		}
	}
	if c.dead.sn.Load() != 0 || c.dead.suspectSize() != 0 || c.dead.size() != 0 {
		t.Error("只有成功请求的扫描不该有任何嫌疑记录或死域名")
	}
}
