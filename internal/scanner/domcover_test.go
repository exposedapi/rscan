package scanner

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/testapp"
	"github.com/r1s1226/rscan/internal/verify"
)

// TestDOMCoverage is the acceptance case for the DOM detection capability.
//
// Every DOM case in the practice target corresponds to a way of writing code that really exists: different data sources
// (fragment, query string, window.name, referrer, postMessage, storage)
// paired with different dangerous sinks (innerHTML, document.write, eval, Function,
// setAttribute, srcdoc, DOMParser and so on). Only finding all of them earns the words "full coverage".
func TestDOMCoverage(t *testing.T) {
	if testing.Short() {
		t.Skip("requires starting Chrome, skipping in short mode")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 6
	cfg.BrowserPool = 6
	cfg.MaxDepth = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}

	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("headless browser unavailable: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanDOM(ctx, BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers()))

	found := map[string]*model.Finding{}
	for _, f := range sc.Findings() {
		if f.Kind != model.KindDOM {
			continue
		}
		key := pathOf(f.TriggerURL) + "|" + f.DOMSink
		found[key] = f
	}

	var missed []string
	for _, c := range testapp.DOMCases() {
		hit := false
		for key, f := range found {
			if !strings.HasPrefix(key, c.Path+"|") {
				continue
			}
			// the sink name may carry a prefix, for example setAttribute:onerror
			if f.DOMSink == c.Sink || strings.HasPrefix(f.DOMSink, strings.Split(c.Sink, ":")[0]) {
				hit = true
			}
		}
		if !hit {
			missed = append(missed, c.Path+" ("+c.Source+" -> "+c.Sink+")")
		}
	}

	t.Logf("%d DOM cases, %d detected", len(testapp.DOMCases()), len(testapp.DOMCases())-len(missed))
	for key, f := range found {
		t.Logf("  match %-46s source=%s confidence=%s", key, f.DOMSource, f.Confidence)
	}
	for _, m := range missed {
		t.Errorf("missed DOM case: %s", m)
	}
}

func pathOf(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return "/"
	}
	p := rest[j:]
	if k := strings.IndexAny(p, "?#"); k >= 0 {
		p = p[:k]
	}
	return p
}

// TestTemplateInjection verifies that client-side template injection can be detected.
//
// Template injection needs neither angle brackets nor quotes, only a pair of curly braces.
// The ordinary chars-kept check sees nothing at all -- every special character may be encoded,
// and {{7*7}} is still evaluated by the template engine.
func TestTemplateInjection(t *testing.T) {
	if testing.Short() {
		t.Skip("requires starting Chrome, skipping in short mode")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + testapp.TemplateCase}
	cfg.RateLimit = 0
	cfg.MaxDepth = 0
	cfg.BrowserPool = 2
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatal(err)
	}
	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("headless browser unavailable: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanDOM(ctx, BuildDOMTargets(cw.Pages(), cw.Points(), cw.ScriptParams(), cw.MessageHandlers()))

	var hit *model.Finding
	for _, f := range sc.Findings() {
		if strings.Contains(f.DOMSink, "template evaluation") {
			hit = f
		}
	}
	if hit == nil {
		var got []string
		for _, f := range sc.Findings() {
			got = append(got, f.DOMSink)
		}
		t.Fatalf("should detect client-side template injection, got: %v", got)
	}
	if hit.Confidence != model.ConfConfirmed {
		t.Errorf("template evaluation producing a result is conclusive evidence, confidence should be confirmed, got %s", hit.Confidence)
	}
	if !strings.Contains(hit.Payload, "{{") {
		t.Errorf("the payload should be a template expression, got %q", hit.Payload)
	}
}
