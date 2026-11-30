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

// fullResult is what one complete scan produces.
type fullResult struct {
	findings []*model.Finding
	app      *testapp.App
	stats    *Stats
}

// runFullScan runs the complete flow: crawl + Reflected + Stored + DOM, with real browser verification.
func runFullScan(t *testing.T) fullResult {
	t.Helper()
	if testing.Short() {
		t.Skip("needs to start Chrome, skipping in short mode")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	cfg.BrowserPool = 3
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)

	cli := httpx.New(cfg)
	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	points, pages := cw.Points(), cw.Pages()

	br, err := verify.NewBrowser(ctx, cfg)
	if err != nil {
		t.Skipf("headless browser unavailable: %v", err)
	}
	t.Cleanup(br.Close)

	sc := New(cfg, cli, br)
	sc.ScanReflected(ctx, points)
	sc.ScanStored(ctx, points, pages)
	sc.ScanDOM(ctx, BuildDOMTargets(pages, points, cw.ScriptParams(), cw.MessageHandlers()))

	return fullResult{findings: sc.Findings(), app: app, stats: &sc.Stats}
}

func hasFinding(fs []*model.Finding, kind model.XSSKind, pathFrag, param string) *model.Finding {
	for _, f := range fs {
		if f.Kind == kind && f.Param == param && strings.Contains(f.URL, pathFrag) {
			return f
		}
	}
	return nil
}

// TestFullPipelineFindsAllThreeKinds is the acceptance case for the whole tool:
// all three kinds of vulnerability must be found, not one item may be reported on a safe page, and a destructive endpoint must not be touched even once.
func TestFullPipelineFindsAllThreeKinds(t *testing.T) {
	res := runFullScan(t)

	// Reflected
	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		if hasFinding(res.findings, model.KindReflected, want.Path, want.Param) == nil {
			t.Errorf("missed a Reflected finding: %s parameter %s (%s)", want.Path, want.Param, want.Comment)
		}
	}

	// Stored: the write point is POST /comment, the trigger point is /comments
	stored := hasFinding(res.findings, model.KindStored, "/comment", "text")
	if stored == nil {
		t.Error("missed the Stored XSS")
	} else if !strings.Contains(stored.TriggerURL, "/comments") {
		t.Errorf("the Stored trigger page should be /comments, got %s", stored.TriggerURL)
	}

	// DOM: location.hash flows into innerHTML
	dom := hasFinding(res.findings, model.KindDOM, "/dom", "location.hash")
	if dom == nil {
		t.Error("missed the DOM XSS")
	} else {
		if dom.DOMSink != "innerHTML" {
			t.Errorf("the DOM sink should be innerHTML, got %q", dom.DOMSink)
		}
		if dom.DOMSource != "location.hash" {
			t.Errorf("the DOM source should be location.hash, got %q", dom.DOMSource)
		}
	}

	// zero false positives
	for _, safe := range testapp.SafePaths() {
		for _, f := range res.findings {
			if strings.Contains(f.URL, safe) || strings.Contains(f.TriggerURL, safe) {
				t.Errorf("false positive: %s protects correctly yet %s was reported", safe, f.Kind)
			}
		}
	}

	// zero destructive visits
	if n := res.app.DangerousHits(); n != 0 {
		t.Errorf("destructive endpoints were visited %d times, must be 0", n)
	}

	t.Logf("%d items in all: Reflected %d, Stored %d, DOM %d; %d browser verifications, %d confirmed",
		len(res.findings),
		countKind(res.findings, model.KindReflected),
		countKind(res.findings, model.KindStored),
		countKind(res.findings, model.KindDOM),
		res.stats.BrowserChecks.Load(), res.stats.BrowserConfirm.Load())
}

// TestBrowserRaisesConfidence verifies that browser verification really does raise the confidence.
// If this does not hold, the verification path is spinning idle.
func TestBrowserRaisesConfidence(t *testing.T) {
	res := runFullScan(t)
	if len(res.findings) == 0 {
		t.Fatal("a vulnerability should be reported")
	}
	confirmed := 0
	for _, f := range res.findings {
		if f.Confidence == model.ConfConfirmed {
			confirmed++
		}
	}
	if confirmed == 0 {
		t.Fatal("with the browser enabled not a single item was execution confirmed, the verification path may not really be working")
	}
	if confirmed*2 < len(res.findings) {
		t.Errorf("the confirmation rate is too low: %d/%d", confirmed, len(res.findings))
	}
	if res.stats.BrowserConfirm.Load() == 0 {
		t.Error("the browser confirmation count is 0")
	}
}

// TestSeverityReflectsKind verifies that Stored is more severe than Reflected.
func TestSeverityReflectsKind(t *testing.T) {
	res := runFullScan(t)
	for _, f := range res.findings {
		if f.Kind == model.KindStored && f.Confidence == model.ConfConfirmed && f.Severity != model.SevCritical {
			t.Errorf("a confirmed Stored finding should be at the Critical level, got %s", f.Severity)
		}
	}
}

// TestStoredSeedsAreTagged verifies that the test data written into the target carries an identifiable prefix, so it can be cleaned up afterwards.
func TestStoredSeedsAreTagged(t *testing.T) {
	if seedTag == "" {
		t.Fatal("the seeded data must carry an identifiable prefix")
	}
	if !strings.Contains(seedTag, "rscan") {
		t.Errorf("the prefix should show its origin at a glance, got %q", seedTag)
	}
}

func countKind(fs []*model.Finding, k model.XSSKind) int {
	n := 0
	for _, f := range fs {
		if f.Kind == k {
			n++
		}
	}
	return n
}
