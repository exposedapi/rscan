package engine

import (
	"context"
	"sync"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
)

// counter numbers the findings uniformly.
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

// reconStream keeps sending the injection points newly found during the crawl stage on to
// reconnaissance in a continuous stream.
type reconStream struct {
	ch chan *model.InjectionPoint
	wg sync.WaitGroup
	on bool
}

// startReconStream connects up the pipe from the crawl to reconnaissance. It does nothing when
// enabled is false.
func startReconStream(ctx context.Context, cw *crawler.Crawler, sc *scanner.Scanner, enabled bool) *reconStream {
	s := &reconStream{on: enabled}
	if !enabled {
		return s
	}
	// Make the buffer a bit larger: the callback runs synchronously inside the crawl goroutine, so
	// a full buffer stalls the crawl.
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

// wait closes the entrance and waits for reconnaissance to wrap up.
//
// The injection points are pushed synchronously inside the crawl goroutine, so by the time the
// crawl returns everything that should have been pushed has been pushed; nothing is missed.
func (s *reconStream) wait() {
	if !s.on {
		return
	}
	close(s.ch)
	s.wg.Wait()
}
