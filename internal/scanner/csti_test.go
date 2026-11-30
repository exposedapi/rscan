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
	"github.com/r1s1226/rscan/internal/testapp"
	"github.com/r1s1226/rscan/internal/verify"
)

// A template-injection payload must not carry its own criterion.
//
// The way the verdict is reached is "the marker string can be found in the page HTML". If the
// payload hard-codes that literal, then any page that reflects the input back -- even one that
// only sets textContent, which is not a vulnerability at all -- gets judged as "the template
// was evaluated".
//
// This one guards a real false positive: vibe.example.com was reported as "execution
// confirmed", when in fact the page merely reflected location.hash back and an alert payload in
// its place did not pop at all. The right approach is to have the marker computed by an
// expression (42*42 making up 1764, for instance), so that the marker appearing on the page can
// only be the result of evaluation.
func TestTemplatePayloadsDoNotCarryTheirOwnMarker(t *testing.T) {
	const marker = "__RSCAN_EVAL_1764__"
	for _, p := range templatePayloads() {
		if strings.Contains(p, marker) {
			t.Errorf("the payload carries the criterion marker itself, any reflecting page would be misjudged as evaluated:\n  %s", p)
		}
	}
}

// The other way round: every payload must really be able to compute that marker, otherwise real
// vulnerabilities get missed.
func TestTemplatePayloadsComputeTheMarker(t *testing.T) {
	for _, p := range templatePayloads() {
		if !strings.Contains(p, "__RSCAN_EVAL_") {
			t.Errorf("the payload has no marker prefix, the evaluation result cannot be recognised: %s", p)
		}
		if !strings.Contains(p, "42*42") {
			t.Errorf("the numeric part of the marker should be computed by an expression rather than hard-coded: %s", p)
		}
	}
}

// end-to-end: a page that only reflects the fragment back as plain text must not report a single
// template injection.
//
// The bait page carries Vue's data-v-app marker, so framework detection passes and the
// template-injection probe really does run; but it has no template compiler, and the fragment is
// merely stuffed into textContent. A Vue 3 production build is exactly like this. Get the
// criterion wrong and this reports an "execution confirmed".
func TestEchoOnlyPageIsNotTemplateInjection(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Chrome to start, skipping in short mode")
	}

	app := testapp.New()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + testapp.EchoCase}
	cfg.RateLimit = 0
	cfg.MaxDepth = 0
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

	for _, f := range sc.Findings() {
		if strings.Contains(f.Param, "template") {
			t.Errorf("plain text reflection misreported as template injection:\n  URL %s\n  payload %s\n  evidence %s",
				f.URL, f.Payload, f.Evidence)
		}
	}
}
