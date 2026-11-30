package httpx

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// 把"假 NXDOMAIN 之后多久恢复"这个已接受的残余风险写成一条明文的测试。
//
// 在 Windows 上网络抖动、VPN 掉线、DNS 不可达常被 Go 报成 no such host (IsNotFound),
// 一次持续超过宽限期 (见 deadHostGrace) 的误判会让这个主机名被记成"不存在"。改动之前 (BASE) 这条记忆要撑满
// 60 秒的有效期才作废, 期间对它的请求全部直接失败; 现在改成半开探测: 每隔 deadHostProbeGap 放一个
// 请求出去当探针, 网络恢复之后最多再晚一个探测间隔就能用了。所以:
//   - 探测间隔钉死在 100 毫秒: 谁想改它就得同时改这条测试, 也就是重新评估恢复延迟和 DNS 查询量的取舍;
//   - 间隔内的请求仍快速失败 (省下的正是真死域名的成本), 间隔一过第一个请求就是探针, 探针成功即恢复;
//   - 有效期 60 秒现在只是记忆没人续期时的内存界, 同样钉住。
func TestDeadHostRecoveryWindowIsOneProbeGap(t *testing.T) {
	if deadHostProbeGap != 100*time.Millisecond {
		t.Fatalf("deadHostProbeGap = %v: 探测间隔是评审接受的 100 毫秒, 改动它要重新评估恢复延迟与 DNS 查询量的取舍", deadHostProbeGap)
	}
	if deadHostTTL != 60*time.Second {
		t.Fatalf("deadHostTTL = %v: 没人续期时记忆的有效期是 60 秒 (内存与陈旧性的界)", deadHostTTL)
	}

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

	// 网络故障期间: 跨过宽限期的两次完整确认 (共 6 次尝试) + 刚建立记忆时允许的那一个探针 (仍是 NXDOMAIN, 续期)
	confirmDead(t, c, clk, "blip.example.test")
	if _, err := c.Do(t.Context(), getReq("http://blip.example.test/")); err == nil {
		t.Fatal("探针在故障期间应失败")
	}
	// 网络恢复。探针刚发过, 间隔内的请求仍快速失败 —— 这就是恢复窗口
	down.Store(false)
	clk.Advance(deadHostProbeGap - time.Millisecond)
	if _, err := c.Do(t.Context(), getReq("http://blip.example.test/")); !errors.Is(err, ErrHostUnresolvable) {
		t.Fatalf("探测间隔内应快速失败, 实际 %v", err)
	}
	// 间隔一过, 第一个请求就是探针, 探针拿到应答: 主机捡回来了, 窗口关上
	clk.Advance(2 * time.Millisecond)
	resp, err := c.Do(t.Context(), getReq("http://blip.example.test/"))
	if err != nil || resp.Text() != "<html>live</html>" {
		t.Fatalf("间隔过后的第一个请求应成功 (探针): %v", err)
	}
	// 两次确认 6 次 + 故障期间的探针 1 次 + 恢复后的探针 1 次; 间隔内的快速失败不拨号
	if got := dials.get("blip.example.test"); got != 8 {
		t.Errorf("整个过程应拨号 8 次, 实际 %d", got)
	}
	// 恢复之后是应答过的主机: 再来假 NXDOMAIN 也不会被记成不存在
	if c.dead.size() != 0 || !c.answered.has("blip.example.test") {
		t.Errorf("恢复之后记忆应被忘掉且记为应答过: dead=%d answered=%v", c.dead.size(), c.answered.has("blip.example.test"))
	}
}
