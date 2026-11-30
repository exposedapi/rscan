package engine

import (
	"context"
	"sync"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// counter 给发现统一编号。
type counter struct {
	mu sync.Mutex
	n  int
}

func newCounter() *counter { return &counter{} }

func (c *counter) next() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return c.n
}

// reconStream 把抓取阶段新发现的注入点源源不断地送去侦察。
type reconStream struct {
	ch chan *model.InjectionPoint
	wg sync.WaitGroup
	on bool
}

// startReconStream 接好抓取到侦察的管道。enabled 为假时什么也不做。
func startReconStream(ctx context.Context, cw *crawler.Crawler, sc *scanner.Scanner, enabled bool) *reconStream {
	s := &reconStream{on: enabled}
	if !enabled {
		return s
	}
	// 缓冲开大一些: 回调是在抓取协程里同步执行的, 缓冲满了会把抓取卡住。
	s.ch = make(chan *model.InjectionPoint, 4096)
	cw.OnPoints = func(ps []*model.InjectionPoint) {
		for _, p := range ps {
			select {
			case s.ch <- p:
			case <-ctx.Done():
				return
			}
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		sc.ScanReconStream(ctx, s.ch)
	}()
	return s
}

// wait 关掉入口并等侦察收尾。
//
// 注入点是在抓取协程里同步推送的, 所以抓取返回时该推的都推完了, 不会漏。
func (s *reconStream) wait() {
	if !s.on {
		return
	}
	close(s.ch)
	s.wg.Wait()
}
