package engine

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/testapp"
)

// The cancellation test with a real browser (skipped in short mode, run only in a locked run of its
// own): the engine is cancelled while parallel DOM is on -- the return must be prompt, the number
// of findings called back equals the number of findings in the report, there are no more callbacks
// after the return, no goroutine is left behind, and no browser temp directory built by this run is
// left behind.

type countSink struct {
	logs     atomic.Int64
	findings atomic.Int64
	returned atomic.Bool
	late     atomic.Int64
	lines    chan string
}

func (c *countSink) Log(f string, a ...any) {
	c.logs.Add(1)
	if c.lines != nil {
		select {
		case c.lines <- f:
		default:
		}
	}
}
func (c *countSink) Verbose(string, ...any)                 {}
func (c *countSink) CrawlProgress(int, int, string, string) {}
func (c *countSink) ScanProgress(scanner.Event)             {}
func (c *countSink) Finding(*model.Finding, int) {
	if c.returned.Load() {
		c.late.Add(1)
	}
	c.findings.Add(1)
}

func chromedpDirs() map[string]bool {
	out := map[string]bool{}
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), "chromedp-runner*"))
	for _, d := range m {
		out[d] = true
	}
	return out
}

func TestParallelDOMCancelWithRealBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("needs to start Chrome, skipping in short mode")
	}
	for _, c := range []struct {
		name  string
		after time.Duration
	}{
		{"cancelled during the crawl", 25 * time.Second},
		{"cancelled after the crawl has ended", 70 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			app := testapp.New()
			srv := httptest.NewServer(app)
			defer srv.Close()

			cfg := config.Default()
			cfg.Targets = []string{srv.URL + "/"}
			cfg.RateLimit = 0
			cfg.Concurrency = 10
			cfg.BrowserPool = 4
			cfg.Timeout = 15 * time.Second
			if err := cfg.Compile(); err != nil {
				t.Fatal(err)
			}

			before := chromedpDirs()
			runtime.GC()
			base := runtime.NumGoroutine()

			sink := &countSink{}
			ctx, cancel := context.WithCancel(context.Background())
			timer := time.AfterFunc(c.after, cancel)
			defer timer.Stop()
			t0 := time.Now()
			res, err := Run(ctx, cfg, Options{NoPassive: true, ParallelDOM: true}, sink)
			elapsed := time.Since(t0)
			sink.returned.Store(true)
			cancel()
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if over := elapsed - c.after; over > 25*time.Second {
				t.Fatalf("returned only %v after the cancel", over)
			}
			t.Logf("cancelled at %v, returned at %v (%v more); %d findings called back, %d in the report", c.after, elapsed.Round(time.Millisecond), (elapsed - c.after).Round(time.Millisecond), sink.findings.Load(), len(res.Report.Findings))
			if !res.Interrupted {
				t.Errorf("it should be marked as interrupted")
			}
			time.Sleep(500 * time.Millisecond)
			if sink.late.Load() != 0 {
				t.Errorf("%d findings were still called back after the return", sink.late.Load())
			}
			if int(sink.findings.Load()) != len(res.Report.Findings) {
				t.Errorf("%d called back, %d in the report", sink.findings.Load(), len(res.Report.Findings))
			}
			deadline := time.Now().Add(15 * time.Second)
			for runtime.NumGoroutine() > base+4 && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(100 * time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > base+4 {
				buf := make([]byte, 1<<20)
				buf = buf[:runtime.Stack(buf, true)]
				for _, marker := range []string{"(*DOMStream)", "scanDOMIncremental", "ScanDOMResume", "verify.(*Browser)"} {
					if strings.Contains(string(buf), marker) {
						t.Errorf("there are still goroutines related to %s after the cancel:\n%s", marker, buf)
						break
					}
				}
				t.Logf("goroutine %d (baseline %d): the extra ones are most likely idle HTTP connections", n, base)
			}
			// The browser temp directories built by this run should already have been deleted
			time.Sleep(2 * time.Second)
			for d := range chromedpDirs() {
				if !before[d] {
					t.Errorf("a browser temp directory built by this run is still there after the cancel: %s", d)
				}
			}
		})
	}
}
