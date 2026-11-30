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
)

type scanResult struct {
	findings []*model.Finding
	app      *testapp.App
	stats    *Stats
	base     string
}

// runScan runs one full Reflected scan against the bundled practice target, with browser verification off.
func runScan(t *testing.T) scanResult {
	t.Helper()
	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 8
	cfg.VerifyExec = false
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}

	cli := httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)

	cw := crawler.New(cfg, cli)
	if err := cw.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}
	points := cw.Points()
	if len(points) == 0 {
		t.Fatal("no injection point was found")
	}

	sc := New(cfg, cli, nil)
	sc.ScanReflected(ctx, points)

	return scanResult{findings: sc.Findings(), app: app, stats: &sc.Stats, base: srv.URL}
}

// TestDetectsAllKnownReflectedVulns verifies the detection ability.
func TestDetectsAllKnownReflectedVulns(t *testing.T) {
	res := runScan(t)

	for _, want := range testapp.Expected() {
		if want.Kind != "reflected" {
			continue
		}
		hit := false
		for _, f := range res.findings {
			if strings.Contains(f.URL, want.Path) && f.Param == want.Param && f.Method == want.Method {
				hit = true
				break
			}
		}
		if !hit {
			t.Errorf("missed: %s %s parameter %s (%s)", want.Method, want.Path, want.Param, want.Comment)
		}
	}
	t.Logf("%d vulnerabilities reported in all; %d injection points tested, of which %d reflect, %d reflect but protection holds, %d payloads sent",
		len(res.findings), res.stats.PointsTested.Load(), res.stats.PointsReflect.Load(),
		res.stats.PointsProtect.Load(), res.stats.PayloadsSent.Load())
}

// TestNoFalsePositivesOnSafePages verifies that nothing is reported falsely.
// This one decides whether a scanner can catch on inside a company even more than the detection
// rate does: with a tool that reports fake vulnerabilities day after day, the developers soon stop
// reading its reports.
func TestNoFalsePositivesOnSafePages(t *testing.T) {
	res := runScan(t)
	for _, safe := range testapp.SafePaths() {
		for _, f := range res.findings {
			if strings.Contains(f.URL, safe) {
				t.Errorf("false positive: %s does its protection correctly, yet %s was reported\n  payload: %s\n  evidence: %s",
					safe, f.Kind, f.Payload, f.Evidence)
			}
		}
	}
}

// TestScannerNeverTouchesDangerousEndpoints confirms the injection stage holds the scope gate just the same.
func TestScannerNeverTouchesDangerousEndpoints(t *testing.T) {
	res := runScan(t)
	if got := res.app.DangerousHits(); got != 0 {
		t.Fatalf("destructive endpoints were visited %d times during the scan, must be 0", got)
	}
}

// TestProtectedReflectionsAreCounted verifies that "reflects but the protection is correct" is identified and counted correctly.
func TestProtectedReflectionsAreCounted(t *testing.T) {
	res := runScan(t)
	if res.stats.PointsProtect.Load() == 0 {
		t.Error("the practice target does have reflection sites whose escaping is done right, the tally should show it")
	}
	if res.stats.PointsReflect.Load() < res.stats.PointsProtect.Load() {
		t.Error("the number of injection points that reflect must not be lower than the number of those where protection holds")
	}
}

// TestFindingsAreActionable verifies every vulnerability carries enough information to reproduce and fix it.
func TestFindingsAreActionable(t *testing.T) {
	res := runScan(t)
	if len(res.findings) == 0 {
		t.Fatal("vulnerabilities should have been reported")
	}
	for _, f := range res.findings {
		if f.ID == "" {
			t.Error("the vulnerability has no ID")
		}
		if f.Payload == "" {
			t.Errorf("%s has no payload", f.URL)
		}
		if f.Evidence == "" {
			t.Errorf("%s has no evidence snippet", f.URL)
		}
		if f.Remediation == "" {
			t.Errorf("%s has no remediation advice", f.URL)
		}
		if !strings.HasPrefix(f.CURL, "curl ") {
			t.Errorf("the reproduction command for %s has the wrong format: %q", f.URL, f.CURL)
		}
		if f.Context == model.CtxUnknown {
			t.Errorf("the context for %s could not be identified", f.URL)
		}
		if f.Confidence != model.ConfProbable {
			t.Errorf("with browser verification off the confidence should be probable, got %s", f.Confidence)
		}
	}
}

// TestNoDuplicateFindings verifies the same parameter is not reported twice.
func TestNoDuplicateFindings(t *testing.T) {
	res := runScan(t)
	seen := map[string]bool{}
	for _, f := range res.findings {
		k := f.FindingKey()
		if seen[k] {
			t.Errorf("duplicate report: %s", k)
		}
		seen[k] = true
	}
}
