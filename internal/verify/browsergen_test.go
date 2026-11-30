package verify

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 假浏览器: 只记启停次数, 不起真进程。测的是"换代"的调度逻辑。
type fakeGens struct {
	mu       sync.Mutex
	started  int
	stopped  int
	attempts int // 启动尝试次数 (含失败的)
	failing  bool
	stopWork time.Duration // 每代收尾要花多久, 模拟等进程退出和删目录
	all      []*gen
}

func (f *fakeGens) start(context.Context) (*gen, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts++
	if f.failing {
		return nil, errors.New("起不来")
	}
	f.started++
	g := &gen{baseCtx: context.Background(), born: time.Now()}
	g.cleanup = func() {
		time.Sleep(f.stopWork)
		f.mu.Lock()
		f.stopped++
		f.mu.Unlock()
	}
	f.all = append(f.all, g)
	return g, nil
}

func (f *fakeGens) counts() (started, stopped int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.started, f.stopped
}

func newTestPool(t *testing.T, afterTabs int64) (*genPool, *fakeGens) {
	t.Helper()
	oldTabs, oldAge, oldCap, oldRetry := recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter
	recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter = afterTabs, time.Hour, 1<<40, time.Minute
	t.Cleanup(func() {
		recycleAfterTabs, recycleAfterAge, recycleProfileCap, recycleRetryAfter = oldTabs, oldAge, oldCap, oldRetry
	})
	f := &fakeGens{}
	first, _ := f.start(nil)
	return newGenPool(context.Background(), first, f.start), f
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("等不到: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 开满阈值个标签页之后换新的一代; 标签页用完归还, 旧的才被关。
func TestRecycleAfterTabsStartsNewGenAndStopsOldOnlyWhenDrained(t *testing.T) {
	p, f := newTestPool(t, 3)
	first := p.cur

	var releases []func()
	for i := 0; i < 3; i++ {
		_, rel, err := p.acquire()
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, rel)
	}
	waitFor(t, "换上新一代", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.cur != first })

	// 还有 3 个在途的标签页压在旧一代上: 不能关。
	time.Sleep(50 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("旧的一代还有在途标签页, 不该被关, 已关 %d 个", stopped)
	}
	// 新标签页去新的一代。
	g, rel, _ := p.acquire()
	if g == first {
		t.Fatal("换代之后新标签页还在用旧的一代")
	}
	rel()

	for _, r := range releases {
		r()
	}
	waitFor(t, "旧一代在标签页都归还之后被关", func() bool { _, s := f.counts(); return s == 1 })
	if started, _ := f.counts(); started != 2 {
		t.Errorf("应当一共起过 2 代 (初始 + 一次回收), 实际 %d", started)
	}
}

// 没有在途标签页时, 换代之后旧的立刻关。
func TestRecycleStopsIdleOldGenImmediately(t *testing.T) {
	p, f := newTestPool(t, 1)
	_, rel, _ := p.acquire()
	rel()
	waitFor(t, "旧一代被关", func() bool { _, s := f.counts(); return s == 1 })
}

// 换不起来 (比如内存吃紧): 继续用旧的, 不报错, 到重试间隔之前不再反复尝试。
func TestRecycleFailureKeepsServingAndBacksOff(t *testing.T) {
	p, f := newTestPool(t, 1)
	f.mu.Lock()
	f.failing = true
	f.mu.Unlock()

	clock := time.Now()
	p.now = func() time.Time { return clock }
	var logs atomic.Int32
	p.logf = func(string, ...any) { logs.Add(1) }

	first := p.cur
	for i := 0; i < 5; i++ {
		g, rel, err := p.acquire()
		if err != nil || g != first {
			t.Fatalf("回收失败时应当继续用当前这代: err=%v", err)
		}
		rel()
	}
	waitFor(t, "记下一条失败日志", func() bool { return logs.Load() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if logs.Load() != 1 {
		t.Errorf("重试间隔内不该再反复尝试, 失败日志 %d 条", logs.Load())
	}
	f.mu.Lock()
	attempts := f.attempts
	f.mu.Unlock()
	if attempts != 2 { // 初始那一代一次 + 回收失败的一次; 之后的 acquire 都在退避期内, 不该再试
		t.Errorf("退避期内不该再尝试启动, 启动尝试共 %d 次 (想要 2)", attempts)
	}

	// 过了重试间隔、浏览器又能起来了: 这次换成功。
	f.mu.Lock()
	f.failing = false
	f.mu.Unlock()
	clock = clock.Add(2 * time.Minute)
	_, rel, _ := p.acquire()
	rel()
	waitFor(t, "间隔之后换代成功", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.cur != first })
}

// 同时有很多个标签页请求, 只会触发一次回收。
func TestRecycleTriggersOnlyOnceUnderConcurrency(t *testing.T) {
	p, f := newTestPool(t, 10)
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, rel, err := p.acquire(); err == nil {
				time.Sleep(time.Millisecond)
				rel()
			}
		}()
	}
	wg.Wait()
	// 200 个标签页、阈值 10: 会换若干代, 但每代之间各自只换一次, 不会一代换出两个新的。
	waitFor(t, "收尾", func() bool {
		s, st := f.counts()
		p.mu.Lock()
		defer p.mu.Unlock()
		return st == s-1 && len(p.draining) == 0 && !p.recycling
	})
	started, stopped := f.counts()
	if stopped != started-1 {
		t.Errorf("起了 %d 代, 只该留 1 代在用, 实际关了 %d 代", started, stopped)
	}
}

// 存活时间到了也换。
func TestRecycleByAge(t *testing.T) {
	p, f := newTestPool(t, 1<<40)
	clock := time.Now()
	p.now = func() time.Time { return clock }
	p.cur.born = clock
	_, rel, _ := p.acquire()
	rel()
	if s, _ := f.counts(); s != 1 {
		t.Fatalf("没到时间不该换, 起过 %d 代", s)
	}
	clock = clock.Add(2 * time.Hour)
	_, rel, _ = p.acquire()
	rel()
	waitFor(t, "超龄之后换代", func() bool { s, _ := f.counts(); return s == 2 })
}

// 临时目录涨过上限也换: 每开 profileCheckEvery 个标签页量一次。
func TestRecycleByProfileSize(t *testing.T) {
	p, f := newTestPool(t, 1<<40)
	oldEvery := profileCheckEvery
	profileCheckEvery = 2
	recycleProfileCap = 100
	t.Cleanup(func() { profileCheckEvery = oldEvery })
	p.sizeOf = func(*gen) int64 { return 1000 }

	for i := 0; i < 4; i++ {
		_, rel, _ := p.acquire()
		rel()
		time.Sleep(10 * time.Millisecond)
	}
	waitFor(t, "目录超限之后换代", func() bool { s, _ := f.counts(); return s >= 2 })
}

// 关闭: 所有代 (当前的和还在收尾的) 都立刻停, 之后不能再开标签页; 可重复关闭。
func TestCloseStopsEveryGeneration(t *testing.T) {
	p, f := newTestPool(t, 1)
	_, rel, _ := p.acquire() // 压住旧一代, 让它停在 draining 里
	waitFor(t, "换代", func() bool { s, _ := f.counts(); return s == 2 })
	_ = rel

	p.close()
	p.close()
	if _, stopped := f.counts(); stopped != 2 {
		t.Errorf("关闭时两代都该停, 实际停了 %d 代", stopped)
	}
	if _, _, err := p.acquire(); !errors.Is(err, errBrowserClosed) {
		t.Errorf("关闭之后再开标签页应当报 errBrowserClosed, 实际 %v", err)
	}
	rel() // 关闭之后归还不能出问题 (不重复停、不 panic)
}

// 关闭时新浏览器恰好起好了 (启动不理会取消): close 要等在途的回收收尾, 并且把新起的那代停掉 ——
// 否则 close 返回之后还会冒出一个浏览器、留下一个临时目录。
func TestCloseWaitsForAnInFlightRecycleAndStopsItsResult(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 1
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	f := &fakeGens{}
	first, _ := f.start(nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	p := newGenPool(context.Background(), first, func(c context.Context) (*gen, error) {
		close(entered)
		<-release // 模拟新浏览器启动很慢, 而且这次启动不理会取消
		return f.start(c)
	})

	_, rel, _ := p.acquire()
	rel()
	<-entered
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(release)
	}()
	p.close() // 必须等到迟到的新一代起好并被停掉

	if s, st := f.counts(); s != 2 || st != 2 {
		t.Errorf("close 返回时两代都该已停: 起了 %d 代, 停了 %d 代", s, st)
	}
}

// 关闭时新浏览器还没起好: 取消让启动立刻中止, close 不会干等启动超时。
func TestCloseAbortsASlowStartPromptly(t *testing.T) {
	oldTabs := recycleAfterTabs
	recycleAfterTabs = 1
	t.Cleanup(func() { recycleAfterTabs = oldTabs })

	f := &fakeGens{}
	first, _ := f.start(nil)
	entered := make(chan struct{})
	p := newGenPool(context.Background(), first, func(c context.Context) (*gen, error) {
		close(entered)
		<-c.Done() // 像真的启动一样响应取消
		return nil, c.Err()
	})

	_, rel, _ := p.acquire()
	rel()
	<-entered
	done := make(chan struct{})
	go func() { p.close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("close 应当取消在途的启动并立刻返回, 却卡住了")
	}
}

// 门槛参数的默认值钉死: 改小了会让普通扫描也被频繁换浏览器。
func TestRecycleDefaultsAreGenerous(t *testing.T) {
	if recycleAfterTabs < 1000 || recycleAfterAge < time.Hour || recycleProfileCap < 256<<20 {
		t.Errorf("回收阈值过小: tabs=%d age=%v cap=%d", recycleAfterTabs, recycleAfterAge, recycleProfileCap)
	}
}

// 还有在途标签页压着旧一代时, 归还其中一部分不能把它停掉; 最后一个归还了才停。
func TestReleaseDoesNotStopARetiredGenWhileTabsRemain(t *testing.T) {
	p, f := newTestPool(t, 3)
	var rels []func()
	for i := 0; i < 3; i++ {
		_, rel, _ := p.acquire()
		rels = append(rels, rel)
	}
	waitFor(t, "换代", func() bool { s, _ := f.counts(); return s == 2 })

	rels[0]()
	rels[1]()
	time.Sleep(60 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("还有 1 个在途标签页, 旧一代不该被停, 已停 %d 个", stopped)
	}
	rels[2]()
	waitFor(t, "最后一个归还之后才停", func() bool { _, s := f.counts(); return s == 1 })
}

// 归还函数重复调用不能出事: 不把在途数减成负数, 不去停一个正忙的代。
func TestReleaseIsIdempotent(t *testing.T) {
	p, f := newTestPool(t, 2)
	_, r1, _ := p.acquire()
	_, r2, _ := p.acquire() // 第 2 个: 触发换代, 旧一代上还有 r1、r2 两个在途
	waitFor(t, "换代", func() bool { s, _ := f.counts(); return s == 2 })

	r1()
	r1() // 重复归还 r1: 旧一代上仍有 r2 在途
	r1()
	time.Sleep(60 * time.Millisecond)
	if _, stopped := f.counts(); stopped != 0 {
		t.Fatalf("重复归还把还在用的旧一代停掉了 (在途数被减成了负数)")
	}
	r2()
	waitFor(t, "r2 归还之后旧一代才停", func() bool { _, s := f.counts(); return s == 1 })
}

// 关闭要等后台已经派出去的停止做完: 最后一个在途标签页刚归还、旧一代的收尾
// (等进程退出、删临时目录) 还在进行时就关闭, 返回的时候两代都必须已经收拾干净。
func TestCloseWaitsForBackgroundStops(t *testing.T) {
	p, f := newTestPool(t, 1)
	f.mu.Lock()
	f.stopWork = 300 * time.Millisecond
	f.mu.Unlock()

	_, rel, _ := p.acquire() // 阈值 1: 触发换代
	waitFor(t, "换代", func() bool { s, _ := f.counts(); return s == 2 })
	rel() // 旧一代空了, 后台开始收尾 (要花 300 ms)

	p.close()
	if s, st := f.counts(); s != 2 || st != 2 {
		t.Errorf("close 返回时两代都该已收拾完: 起了 %d 代, 收拾完 %d 代", s, st)
	}
}
