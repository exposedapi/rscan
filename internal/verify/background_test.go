package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsBackgroundMarker(t *testing.T) {
	if isBackground(context.Background()) {
		t.Fatal("普通 context 不该带后台标记")
	}
	ctx := WithBackground(context.Background())
	if !isBackground(ctx) {
		t.Fatal("WithBackground 之后应当带标记")
	}
	// 派生的 context 继承标记 (载荷确认走的就是同一个 ctx)
	child, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if !isBackground(child) {
		t.Fatal("子 context 应当继承后台标记")
	}
}

// 零值不限制: 随便占多少条都立刻成功。
func TestLaneGateZeroValueIsUnlimited(t *testing.T) {
	var g laneGate
	var rels []func()
	for i := 0; i < 100; i++ {
		rel, err := g.acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		rels = append(rels, rel)
	}
	if g.running() != 100 {
		t.Fatalf("running=%d", g.running())
	}
	for _, r := range rels {
		r()
	}
	if g.running() != 0 {
		t.Fatalf("释放后 running=%d", g.running())
	}
}

// 车道满了就等, 有人释放立刻放行下一个 (不靠轮询: 这里的等待者只在通道上睡)。
func TestLaneGateBlocksUntilRelease(t *testing.T) {
	var g laneGate
	g.setLimit(2)
	r1, _ := g.acquire(context.Background())
	r2, _ := g.acquire(context.Background())

	got := make(chan func(), 1)
	go func() {
		rel, err := g.acquire(context.Background())
		if err != nil {
			t.Error(err)
			return
		}
		got <- rel
	}()
	select {
	case <-got:
		t.Fatal("车道已满, 第三个不该放行")
	case <-time.After(80 * time.Millisecond):
	}
	r1()
	select {
	case rel := <-got:
		rel()
	case <-time.After(3 * time.Second):
		t.Fatal("释放之后等待者没被唤醒")
	}
	r2()
	// 重复调用释放函数不能把计数减成负数
	r2()
	if g.running() != 0 {
		t.Fatalf("running=%d", g.running())
	}
}

func TestLaneGateContextCancelWhileWaiting(t *testing.T) {
	var g laneGate
	g.setLimit(1)
	rel, _ := g.acquire(context.Background())
	defer rel()

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := g.acquire(ctx)
		errc <- err
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("应当返回取消错误: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("取消后等待者没有退出")
	}
	if g.running() != 1 {
		t.Fatalf("取消的等待者不该占车道: running=%d", g.running())
	}
}

// 抓取结束时放开上限 (setLimit(0)): 正在排队的全部立刻放行。
func TestLaneGateLiftingLimitWakesEveryone(t *testing.T) {
	var g laneGate
	g.setLimit(1)
	rel, _ := g.acquire(context.Background())
	defer rel()

	const n = 6
	var wg sync.WaitGroup
	var passed atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := g.acquire(context.Background())
			if err == nil {
				passed.Add(1)
				defer r()
				time.Sleep(20 * time.Millisecond)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	if passed.Load() != 0 {
		t.Fatalf("上限没放开时不应有人通过: %d", passed.Load())
	}
	g.setLimit(0)
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("放开上限后排队者没有全部通过")
	}
	if passed.Load() != n {
		t.Fatalf("passed=%d", passed.Load())
	}
}

// 压力: 很多协程反复抢 3 条车道, 同一时刻在车道里的永远不超过 3。
func TestLaneGateNeverExceedsLimit(t *testing.T) {
	var g laneGate
	const limit = 3
	g.setLimit(limit)
	var cur, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				rel, err := g.acquire(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				c := cur.Add(1)
				for {
					p := peak.Load()
					if c <= p || peak.CompareAndSwap(p, c) {
						break
					}
				}
				time.Sleep(50 * time.Microsecond)
				cur.Add(-1)
				rel()
			}
		}()
	}
	wg.Wait()
	if peak.Load() > limit {
		t.Fatalf("峰值 %d 超过车道数 %d", peak.Load(), limit)
	}
	if g.running() != 0 {
		t.Fatalf("running=%d", g.running())
	}
}

// Browser.visit 的闸门顺序: 后台访问在车道满时卡在车道上 (没碰到标签页池), 普通访问不受影响。
func TestBrowserVisitBackgroundWaitsForLaneAndPlainDoesNot(t *testing.T) {
	p, _ := newTestPool(t, 1000)
	p.close() // 关掉之后 newTab 立刻返回 errBrowserClosed, 测的只是 visit 前面的闸门
	b := &Browser{sem: make(chan struct{}, 2), pool: p}
	b.SetBackgroundLanes(1)
	hold, err := b.lanes.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// 普通访问: 直接走到 newTab 才失败, 不受车道影响。
	if _, err := b.Visit(context.Background(), "http://x.test/", ""); !errors.Is(err, errBrowserClosed) {
		t.Fatalf("普通访问应当不被车道拦住: %v", err)
	}

	// 后台访问: 车道被占着就一直等。
	errc := make(chan error, 1)
	go func() {
		_, err := b.Visit(WithBackground(context.Background()), "http://x.test/", "")
		errc <- err
	}()
	select {
	case err := <-errc:
		t.Fatalf("车道被占着, 后台访问不该返回: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	hold()
	select {
	case err := <-errc:
		if !errors.Is(err, errBrowserClosed) {
			t.Fatalf("放行后应当走到 newTab: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("车道释放后后台访问没有继续")
	}
	if b.lanes.running() != 0 {
		t.Fatalf("访问结束后车道应当释放: %d", b.lanes.running())
	}
	// 车道满时 ctx 超时要能退出
	hold, _ = b.lanes.acquire(context.Background())
	defer hold()
	ctx, cancel := context.WithTimeout(WithBackground(context.Background()), 60*time.Millisecond)
	defer cancel()
	if _, err := b.Visit(ctx, "http://x.test/", ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("等车道时超时应当返回 ctx 错误: %v", err)
	}
}

// 回收出新一代之后 onNewGen 被调用, 且调用时新一代已经是当前代。
func TestGenPoolCallsOnNewGenAfterSwitch(t *testing.T) {
	p, _ := newTestPool(t, 2)
	var mu sync.Mutex
	var seen []*gen
	curAtCall := make(chan bool, 4)
	p.onNewGen = func(g *gen) {
		mu.Lock()
		seen = append(seen, g)
		mu.Unlock()
		p.mu.Lock()
		curAtCall <- (p.cur == g)
		p.mu.Unlock()
	}
	for i := 0; i < 2; i++ {
		_, rel, err := p.acquire()
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	select {
	case ok := <-curAtCall:
		if !ok {
			t.Fatal("onNewGen 调用时新一代应当已经是当前代")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("没有调用 onNewGen")
	}
	mu.Lock()
	n := len(seen)
	mu.Unlock()
	if n != 1 {
		t.Fatalf("应当恰好回调一次: %d", n)
	}
	if got := len(p.allGens()); got < 1 {
		t.Fatalf("allGens=%d", got)
	}
	p.close()
}

// 后台上下文: 浏览器没就绪 (这里是假的一代) 时创建失败, 失败会被记住; 释放之后不允许再建。
func TestBackgroundContextFailureIsRememberedAndReleaseBlocksNewOnes(t *testing.T) {
	g := &gen{baseCtx: context.Background()}
	_, err := g.backgroundContextID()
	if !IsNoBackgroundContext(err) {
		t.Fatalf("应当是 errNoBackgroundContext: %v", err)
	}
	_, err2 := g.backgroundContextID()
	if err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("失败应当被记住: %v vs %v", err2, err)
	}
	g2 := &gen{baseCtx: context.Background()}
	g2.releaseBackgroundContext() // 没创建过也不 panic
	if _, err := g2.backgroundContextID(); !IsNoBackgroundContext(err) {
		t.Fatalf("释放之后不允许再创建: %v", err)
	}
	if g2.hasBackgroundContext() {
		t.Fatal("不应持有上下文")
	}
}
