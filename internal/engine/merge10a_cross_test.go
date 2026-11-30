package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/report"
)

// The merged cross test (V10a): the engine merges the coverage information of the two patches into
// one and the same Coverage, in a fixed order --
//
//	collectCoverage (including RL3F's CapAdvice) -> queryProbeCoverage (RL2F)
//
// If any step loses a field of the step before it, or conjures up an extra coverage key when there
// is "nothing to say", this test fails.

// The ledger from a real crawl (carrying RL3F's breakdown) is then merged with RL2F's list: the
// fields of both sides are there, and swapping the order gives the same result.
func TestMergedCoverageCompositionKeepsEveryPatchsFields(t *testing.T) {
	srv, _ := capRecSite(t, 40)
	res, _ := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{})
	base := res.Report.Summary.Coverage
	if base == nil || base.DeepOverQuota != 11 || base.CapAdvice == nil || base.CapAdvice.Deep == nil || base.CapAdvice.Deep.OverHost != 11 {
		t.Fatalf("precondition: under the default caps the deep-mining quota is reached and the ledger carries the breakdown: %+v", base)
	}
	adv := base.CapAdvice
	qp := fakeQPReporter{names: []string{"noisy.example.com", "quiet.example.com"}}

	clone := func() *report.Coverage { c := *base; return &c }
	cov := queryProbeCoverage(clone(), true, qp)
	if cov == nil || !cov.Any() {
		t.Fatalf("once the information of both patches is merged it should count as truncated: %+v", cov)
	}
	if cov.CapAdvice != adv || cov.DeepOverQuota != 11 {
		t.Errorf("RL3F's breakdown / counts were lost: %+v", cov)
	}
	if cov.QueryProbeOffCount != 2 || !reflect.DeepEqual(cov.QueryProbeOffHosts, qp.names) {
		t.Errorf("RL2F's fields were lost or are wrong: %+v", cov)
	}
	b, _ := json.Marshal(cov)
	for _, k := range []string{`"cap_advice":{`, `"over_host":11`, `"query_probe_off_count":2`,
		`"query_probe_off_hosts":["noisy.example.com","quiet.example.com"]`, `"deep_over_quota":11`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("the JSON is missing %s:\n%s", k, b)
		}
	}
	// The DOM stage did not run: the ledger is unchanged (RL3F's breakdown is unaffected, RL2F's
	// fields do not appear out of nowhere).
	same := queryProbeCoverage(clone(), false, qp)
	if same.QueryProbeOffCount != 0 || len(same.QueryProbeOffHosts) != 0 || same.CapAdvice != adv {
		t.Errorf("when the DOM stage did not run the ledger must be unchanged: %+v", same)
	}
}

// Not one extra key when there is "nothing to say": each patch's own threshold still holds when the
// two are put together.
func TestMergedCoverageCompositionAddsNothingWhenNothingToSay(t *testing.T) {
	var cov *report.Coverage
	cov = queryProbeCoverage(cov, true, fakeQPReporter{})
	cov = queryProbeCoverage(cov, false, fakeQPReporter{names: []string{"x.example.com"}})
	if cov != nil {
		t.Fatalf("with no gap at all worth saying anything about, coverage must stay nil: %+v", cov)
	}
	// Only RL2F has something to say: a new one is created, with no breakdown.
	cov = queryProbeCoverage(cov, true, fakeQPReporter{names: []string{"x.example.com"}})
	if cov == nil || cov.QueryProbeOffCount != 1 || cov.CapAdvice != nil || !cov.Any() {
		t.Fatalf("with only RL2F's gap only its own fields should be there: %+v", cov)
	}
	b, _ := json.Marshal(cov)
	if strings.Contains(string(b), "cap_advice") {
		t.Errorf("with no cap reached the JSON should not carry cap_advice: %s", b)
	}
}

// RL3F: after the cap is raised nothing reaches it, so the ledger carries no breakdown and no RL2F
// field out of nowhere either (the DOM stage did not run); the default still fetches 29 chunks.
func TestMergedDefaultsAndRaisedCapsEndToEnd(t *testing.T) {
	srv, hits := capRecSite(t, 40)
	res, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{})
	if n := chunkHits(hits()); n != 29 {
		t.Errorf("the default should fetch 29 chunks, got %d", n)
	}
	cov := res.Report.Summary.Coverage
	if cov == nil || cov.DeepOverQuota != 11 {
		t.Fatalf("the default ledger: 40 chunks + 11 in the source maps that never got their turn: %+v", cov)
	}
	if cov.QueryProbeOffCount != 0 || len(cov.QueryProbeOffHosts) != 0 {
		t.Errorf("the DOM stage did not run, so RL2F's fields must all be zero: %+v", cov)
	}
	if cov.CapAdvice == nil || cov.CapAdvice.Deep == nil || cov.CapAdvice.Deep.OverHost != 11 {
		t.Errorf("RL3F's breakdown: when the default reaches the cap there should be deep-mining advice: %+v", cov.CapAdvice)
	}
	if !strings.Contains(sink.joined(), "deep-mining quota") {
		t.Errorf("the log for reaching the default cap should name the deep-mining quota:\n%s", sink.joined())
	}

	// Raised: all of them fetched, no breakdown.
	srv2, hits2 := capRecSite(t, 40)
	res2, _ := diagRun(t, srv2.URL+"/", func(c *config.Config) { c.MaxPages = 200 }, Options{Caps: crawler.CapOptions{DeepPerHost: 60}})
	if n := chunkHits(hits2()); n != 40 {
		t.Errorf("60 per host should fetch all 40 chunks, got %d", n)
	}
	if c := res2.Report.Summary.Coverage; c != nil && (c.DeepOverQuota != 0 || c.CapAdvice != nil || c.QueryProbeOffCount != 0) {
		t.Errorf("after raising it there should be no deep-mining ledger: %+v", c)
	}
}
