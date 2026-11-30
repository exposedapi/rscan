package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/scanner"
	"github.com/r1s1226/rscan/internal/verify"
)

// A Sink that only records the log.
type logSink struct {
	mu   sync.Mutex
	logs []string
}

func (l *logSink) Log(f string, a ...any) {
	l.mu.Lock()
	l.logs = append(l.logs, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}
func (l *logSink) Verbose(string, ...any)                 {}
func (l *logSink) CrawlProgress(int, int, string, string) {}
func (l *logSink) ScanProgress(scanner.Event)             {}
func (l *logSink) Finding(*model.Finding, int)            {}

type fakeVer struct{ scanner.Verifier }

type nopCrawler struct{ enabled bool }

func (n *nopCrawler) EnableDOMFeed() { n.enabled = true }

// When the conditions are not met it states the reason and runs the default flow (nothing is
// started, the crawler's registration is not switched on); without the option it says not one word.
func TestParallelDOMNotApplicableReasons(t *testing.T) {
	cfg := config.Default()
	cfg.EnableDOM = true
	cfg.BrowserPool = 4
	b := &verify.Browser{}
	var ver scanner.Verifier = fakeVer{}

	cases := []struct {
		name    string
		opts    Options
		cfg     func(c *config.Config)
		ver     scanner.Verifier
		browser *verify.Browser
		want    string
	}{
		{"no browser", Options{ParallelDOM: true}, nil, nil, nil, "no usable browser, or DOM detection is off"},
		{"DOM detection turned off", Options{ParallelDOM: true}, func(c *config.Config) { c.EnableDOM = false }, ver, b, "no usable browser, or DOM detection is off"},
		{"sequential mode", Options{ParallelDOM: true, Sequential: true}, nil, ver, b, "crawl-first-then-scan was selected (sequential mode)"},
		{"verify mode", Options{ParallelDOM: true, Confirm: true}, nil, ver, b, "verify mode (--confirm) does not run in parallel"},
		{"only one tab", Options{ParallelDOM: true}, func(c *config.Config) { c.BrowserPool = 1 }, ver, b, "only 1 browser tab, no slot to give away"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cf := *cfg
			if c.cfg != nil {
				c.cfg(&cf)
			}
			if got := parallelDOMBlocker(c.opts, &cf, c.ver, c.browser); got != c.want {
				t.Fatalf("reason %q, want %q", got, c.want)
			}
			sink := &logSink{}
			nc := &nopCrawler{}
			dom := startParallelDOM(context.Background(), c.opts, &cf, c.ver, c.browser, nil, nc, scanner.DOMStreamOptions{}, sink)
			if dom != nil || nc.enabled {
				t.Fatal("it should not be enabled, and should not switch on the crawler's finished-page registration")
			}
			if len(sink.logs) != 1 || !strings.HasPrefix(sink.logs[0], "parallel DOM not enabled: "+c.want+", running the default flow") {
				t.Fatalf("there should be exactly one line giving the reason: %q", sink.logs)
			}
		})
	}

	// All conditions met (the engine only really starts it after this) / no option given / ctx
	// already cancelled: the blocking reason is empty and nothing is printed
	if got := parallelDOMBlocker(Options{ParallelDOM: true}, cfg, ver, b); got != "" {
		t.Fatalf("with all conditions met there should be no blocking reason: %q", got)
	}
	sink := &logSink{}
	if dom := startParallelDOM(context.Background(), Options{}, cfg, ver, b, nil, &nopCrawler{}, scanner.DOMStreamOptions{}, sink); dom != nil || len(sink.logs) != 0 {
		t.Fatalf("without the option it must be completely silent: %v %q", dom, sink.logs)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if dom := startParallelDOM(ctx, Options{ParallelDOM: true}, cfg, ver, b, nil, &nopCrawler{}, scanner.DOMStreamOptions{}, sink); dom != nil || len(sink.logs) != 0 {
		t.Fatalf("with ctx already cancelled it skips silently: %v %q", dom, sink.logs)
	}
}
