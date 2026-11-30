package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// The number of requests in flight at once must not exceed --concurrency, no matter how many stages
// are sending requests in parallel.
//
// This one guards the "crawl and reconnaissance in parallel" change: each of the two stages still has
// a worker goroutine pool of its own, and without this global gate the concurrency the target sees is
// the sum of the two -- the concurrency the user set is quietly doubled, a textbook negative
// optimisation.
func TestClientCapsInFlightRequests(t *testing.T) {
	const limit = 4

	var inFlight, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		for {
			old := peak.Load()
			if n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		// pause a moment, so concurrency really gets a chance to stack up
		time.Sleep(20 * time.Millisecond)
		inFlight.Add(-1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.Concurrency = limit
	cfg.RateLimit = 0 // rate limit off, so the cap can only come from the gate
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg)

	// simulate two stages sending requests at the same time, each stage with limit goroutines of its own
	var wg sync.WaitGroup
	for phase := 0; phase < 2; phase++ {
		for i := 0; i < limit*3; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = c.Do(context.Background(), &model.Request{
					Method: http.MethodGet, URL: srv.URL + "/",
				})
			}()
		}
	}
	wg.Wait()

	if got := peak.Load(); got > limit {
		t.Errorf("peak requests in flight at once %d, over the configured concurrency cap %d", got, limit)
	}
	if peak.Load() < 2 {
		t.Skip("requests run too fast on this machine to stack any concurrency up, so this assertion proves nothing")
	}
}

// With no concurrency cap set it must not block.
func TestClientWithoutGateStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.Concurrency = 0
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c := New(cfg)
	if _, err := c.Do(context.Background(), &model.Request{
		Method: http.MethodGet, URL: srv.URL + "/",
	}); err != nil {
		t.Fatalf("with a concurrency cap of 0 the request failed: %v", err)
	}
}
