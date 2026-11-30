package verify

import (
	"context"
	"sync"
)

// 后台访问标记与"车道闸"。
//
// 并行 DOM 模式要让 DOM 检测在抓取还没结束时就开始, 但浏览器标签页是抓取渲染、DOM 检测和
// 载荷确认共用的那一池 (Browser.sem)。不加约束的话 DOM 会把标签页抢光, 抓取被拖慢。
// 做法: 带后台标记的访问, 在占用 sem 之前先过"车道闸" —— 同一时刻最多 K 个后台访问在
// 排队或在跑, 其余的在车道外等着, 抓取渲染因此永远至少保有 pool-K 个标签页的份额。
// 没带标记的访问 (抓取、默认流程的 DOM 阶段) 完全不经过车道闸, 行为和以前一模一样。

type bgKey struct{}

// WithBackground 返回一个带"后台访问"标记的 context。标记会被这个 context 派生出的
// 所有浏览器访问继承 (包括载荷确认), 它决定两件事: 访问要先过车道闸, 以及标签页开在
// 独立的浏览器上下文里 (见 bgcontext.go)。
func WithBackground(ctx context.Context) context.Context {
	return context.WithValue(ctx, bgKey{}, true)
}

// IsBackground 判断 ctx 是否带后台标记 (测试里的假浏览器据此统计后台访问并发)。
func IsBackground(ctx context.Context) bool { return isBackground(ctx) }

// isBackground 判断 ctx 是否带后台标记。
func isBackground(ctx context.Context) bool {
	v, _ := ctx.Value(bgKey{}).(bool)
	return v
}

// laneGate 限制同时在车道里的后台访问个数。零值可用: limit <= 0 表示不限制。
//
// 等待不靠轮询: 每次释放或改上限都关掉当前的广播通道唤醒所有等待者, 它们回头重新检查。
type laneGate struct {
	mu    sync.Mutex
	limit int
	run   int
	ch    chan struct{} // 有等待者时才建; 释放/改上限时关闭并置空
}

// acquire 占一条车道, 返回释放函数。车道满时一直等到有空位、上限放开或 ctx 取消。
func (g *laneGate) acquire(ctx context.Context) (func(), error) {
	for {
		g.mu.Lock()
		if g.limit <= 0 || g.run < g.limit {
			g.run++
			g.mu.Unlock()
			return sync.OnceFunc(g.release), nil
		}
		if g.ch == nil {
			g.ch = make(chan struct{})
		}
		ch := g.ch
		g.mu.Unlock()

		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (g *laneGate) release() {
	g.mu.Lock()
	g.run--
	g.wakeLocked()
	g.mu.Unlock()
}

// setLimit 改车道上限 (n <= 0 为不限制), 并唤醒所有等待者重新判断。
func (g *laneGate) setLimit(n int) {
	g.mu.Lock()
	if n < 0 {
		n = 0
	}
	g.limit = n
	g.wakeLocked()
	g.mu.Unlock()
}

func (g *laneGate) wakeLocked() {
	if g.ch != nil {
		close(g.ch)
		g.ch = nil
	}
}

// running 返回当前占着车道的后台访问数 (测试和统计用)。
func (g *laneGate) running() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.run
}

// SetBackgroundLanes 设置带后台标记的访问同时最多占几条车道; n <= 0 取消限制。
func (b *Browser) SetBackgroundLanes(n int) { b.lanes.setLimit(n) }
