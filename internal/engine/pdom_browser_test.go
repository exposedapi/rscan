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

// 真浏览器的取消测试 (短模式跳过, 只在加锁的单独运行里跑):
// 引擎在并行 DOM 开启的状态下被取消 -- 返回要及时, 回调过的发现数等于报告里的发现数,
// 返回之后不再有回调, 不留 goroutine, 不留这次运行建出来的浏览器临时目录。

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
		t.Skip("需要启动 Chrome, 跳过短模式")
	}
	for _, c := range []struct {
		name  string
		after time.Duration
	}{
		{"抓取期间取消", 25 * time.Second},
		{"抓取结束之后取消", 70 * time.Second},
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
				t.Fatalf("取消之后 %v 才返回", over)
			}
			t.Logf("取消于 %v, 返回于 %v (多 %v); 回调 %d 条发现, 报告 %d 条", c.after, elapsed.Round(time.Millisecond), (elapsed - c.after).Round(time.Millisecond), sink.findings.Load(), len(res.Report.Findings))
			if !res.Interrupted {
				t.Errorf("应当标记为被中断")
			}
			time.Sleep(500 * time.Millisecond)
			if sink.late.Load() != 0 {
				t.Errorf("返回之后还有 %d 条发现被回调", sink.late.Load())
			}
			if int(sink.findings.Load()) != len(res.Report.Findings) {
				t.Errorf("回调 %d 条, 报告 %d 条", sink.findings.Load(), len(res.Report.Findings))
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
						t.Errorf("取消之后还有 %s 相关的协程:\n%s", marker, buf)
						break
					}
				}
				t.Logf("goroutine %d (基线 %d): 多出来的多半是 HTTP 空闲连接", n, base)
			}
			// 这次运行建出来的浏览器临时目录应当已经删掉
			time.Sleep(2 * time.Second)
			for d := range chromedpDirs() {
				if !before[d] {
					t.Errorf("取消之后还留着本次建出的浏览器临时目录: %s", d)
				}
			}
		})
	}
}
