package crawler

import (
	"sync/atomic"

	"github.com/r1s1226/rscan/internal/model"
)

// maxDoneLog 是完成页面日志的条数上限 (约 20 MB)。满了新来的页面不再登记,
// 它们留给抓取后的 DOM 阶段按默认流程处理, 只是没有提前检测的机会。
const maxDoneLog = 200000

// DonePage 是一个"抓取协程已经完整处理完"的 HTML 页面: 链接、表单、注入点、脚本里挖出的
// 参数名与 message 处理器都已登记。并行 DOM 模式只对这样的页面提前发起浏览器访问。
//
// Mined 和 Handlers 与 jsParams / jsMessages 里存的是同一份切片 (登记之后从不再改),
// 这里只放引用, 不拷贝。
type DonePage struct {
	URL      string
	Mined    []string
	Handlers []MessageHandler
	// Seq 是写入 jsParams / jsMessages 时在 c.mu 下领的流水号 (两样都没写则为 0)。
	//
	// 同一个落点地址可能被多个入口抓到, jsParams 是后写覆盖先写, 而本事件是在 fetchOne
	// 末尾才登记的, 事件的先后和写入的先后可以不一致。消费方凭 Seq 还原"谁是最后一个写入者",
	// 才能和抓取结束后的 BuildDOMTargets 取到同一份脚本名字。
	Seq uint64
}

// domFeed 是并行 DOM 模式在爬虫里的全部状态。默认关闭: 关闭时抓取路径上
// 只多一次原子读, 不加锁、不分配。
type domFeed struct {
	on  atomic.Bool
	log []DonePage // 只增不减, 由 c.mu 保护
	seq uint64     // 由 c.mu 保护
}

// EnableDOMFeed 打开完成页面的登记。必须在 Run 之前调用。
func (c *Crawler) EnableDOMFeed() { c.dom.on.Store(true) }

// nextDOMSeqLocked 领一个流水号。调用方须持有 c.mu; 没开启时返回 0 (不动任何状态)。
func (c *Crawler) nextDOMSeqLocked() uint64 {
	if !c.dom.on.Load() {
		return 0
	}
	c.dom.seq++
	return c.dom.seq
}

// noteDonePage 在一个 HTML 页面处理完毕时登记一条 (只在 EnableDOMFeed 之后)。
//
// 只做一次 append, 不通知任何人也不回调任何东西: 消费方按游标自己来取,
// 所以抓取协程永远不会被 DOM 一侧卡住。
func (c *Crawler) noteDonePage(key string, mined []string, handlers []MessageHandler, seq uint64) {
	if !c.dom.on.Load() {
		return
	}
	c.mu.Lock()
	if len(c.dom.log) < maxDoneLog {
		c.dom.log = append(c.dom.log, DonePage{URL: key, Mined: mined, Handlers: handlers, Seq: seq})
	}
	c.mu.Unlock()
}

// DOMFeedSince 返回游标之后新增的注入点和完成页面, 以及新的游标。
//
// 注入点和完成页面都是只增不减的日志, 所以按下标游标增量读取即可; 每次只拷贝新增的部分
// (指针和小结构体, 不是整份列表), 持锁时间与新增条数成正比。游标越界时按"已读到末尾"处理。
func (c *Crawler) DOMFeedSince(pointCur, pageCur int) (pts []*model.InjectionPoint, pages []DonePage, nextPoint, nextPage int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pointCur < 0 || pointCur > len(c.points) {
		pointCur = len(c.points)
	}
	if pageCur < 0 || pageCur > len(c.dom.log) {
		pageCur = len(c.dom.log)
	}
	if n := len(c.points) - pointCur; n > 0 {
		pts = make([]*model.InjectionPoint, n)
		copy(pts, c.points[pointCur:])
	}
	if n := len(c.dom.log) - pageCur; n > 0 {
		pages = make([]DonePage, n)
		copy(pages, c.dom.log[pageCur:])
	}
	return pts, pages, len(c.points), len(c.dom.log)
}
