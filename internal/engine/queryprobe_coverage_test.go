package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/testapp"
)

// With no host disabled it returns unchanged (nil is still nil), and as long as nothing was
// truncated the CLI JSON is word for word what it was before.
func TestWithQueryProbeOffNoHostsIsIdentity(t *testing.T) {
	if got := withQueryProbeOff(nil, nil, 0); got != nil {
		t.Errorf("a nil ledger should not be created out of nowhere: %+v", got)
	}
	cov := &report.Coverage{PagesCapped: 2}
	if got := withQueryProbeOff(cov, nil, 0); got != cov || got.QueryProbeOffCount != 0 || got.QueryProbeOffHosts != nil {
		t.Errorf("with no disabled host the ledger must be unchanged: %+v", got)
	}
}

// Even with no other truncation a ledger must be created (this is a real coverage gap), and the
// list must be copied.
func TestWithQueryProbeOffCreatesAndCopies(t *testing.T) {
	names := []string{"a.example.com", "b.example.com"}
	cov := withQueryProbeOff(nil, names, 250)
	if cov == nil || !cov.Any() {
		t.Fatalf("a ledger should be created and it should count as truncated: %+v", cov)
	}
	if cov.QueryProbeOffCount != 250 || len(cov.QueryProbeOffHosts) != 2 {
		t.Errorf("the total should be the real 250: %+v", cov)
	}
	names[0] = "changed"
	if cov.QueryProbeOffHosts[0] != "a.example.com" {
		t.Error("the list must be a copy")
	}
	// When the total is smaller than the list length (which should not happen) the list length is
	// taken as the lower bound
	if c := withQueryProbeOff(nil, names, 1); c.QueryProbeOffCount != 2 {
		t.Errorf("the total must not be smaller than the list: %d", c.QueryProbeOffCount)
	}
	// Coexisting with a truncation that is already there
	both := withQueryProbeOff(&report.Coverage{PagesCapped: 5}, names, 2)
	if both.PagesCapped != 5 || both.QueryProbeOffCount != 2 {
		t.Errorf("it should coexist with the truncation already there: %+v", both)
	}
}

// fakeQPReporter is a stand-in for queryProbeReporter: it always returns one fixed list.
type fakeQPReporter struct{ names []string }

func (f fakeQPReporter) QueryProbeOffHosts() ([]string, int) { return f.names, len(f.names) }

// When the DOM stage never ran (--no-dom, the browser will not start, the scan was interrupted
// before the DOM stage), the ledger is unchanged: nil is still nil, and a ledger that is already
// there is not altered either. The first version merged unconditionally, which conjured up an extra
// coverage key and falsely claimed that fragment probing continues as usual.
func TestQueryProbeCoverageNeedsDOMStage(t *testing.T) {
	r := fakeQPReporter{names: []string{"noisy.example.com"}}
	if got := queryProbeCoverage(nil, false, r); got != nil {
		t.Errorf("the DOM stage did not run, so a nil ledger must still be nil: %+v", got)
	}
	cov := &report.Coverage{PagesCapped: 2}
	if got := queryProbeCoverage(cov, false, r); got != cov || got.QueryProbeOffCount != 0 || got.QueryProbeOffHosts != nil {
		t.Errorf("the DOM stage did not run, so a ledger already there must be unchanged: %+v", got)
	}
	// It is only merged once the stage has run
	got := queryProbeCoverage(nil, true, r)
	if got == nil || got.QueryProbeOffCount != 1 || len(got.QueryProbeOffHosts) != 1 {
		t.Errorf("the DOM stage ran and a host had a round skipped, so it should be merged: %+v", got)
	}
	// It ran, but not one host had a round skipped: unchanged
	if got := queryProbeCoverage(nil, true, fakeQPReporter{}); got != nil {
		t.Errorf("with no host that had a round skipped, the ledger must be unchanged: %+v", got)
	}
	if got := queryProbeCoverage(nil, true, nil); got != nil {
		t.Errorf("with no scanner view it returns unchanged: %+v", got)
	}
}

// End-to-end: with the DOM stage off and the target answering 429 over and over (an untitled short
// page is judged blocked), the per-host counter still reaches the threshold, but coverage must not
// show the field that says the query string probe was switched off. The first version reported
// QueryProbeOffHosts=[127.0.0.1] here.
// (After RL1L: this fixture rate limits every 3rd request, which is sustained rate limiting, so the
// coverage ledger does carry rate-limit information -- coverage as a whole is therefore no longer
// required to be nil, only the two query string probe fields are required to stay empty; for a scan
// with no rate limiting at all where the DOM stage did not run, coverage is still nil, see
// TestNoRateLimitNoNewKeys.)
func TestRunWithoutDOMStageNeverReportsQueryProbeOff(t *testing.T) {
	app := testapp.New()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%3 == 0 { // every 3rd request is rate limited
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		app.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	res, sink := diagRun(t, srv.URL+"/", func(c *config.Config) { c.MaxRequests = 400 }, Options{})
	if res.Report.Summary.Blocked == 0 {
		t.Fatal("precondition not met: not one request was judged blocked")
	}
	// Precondition: the per-host counter really did reach the threshold (the log carries the
	// "disabled" line), otherwise this test proves nothing
	if !strings.Contains(sink.joined(), "disabled") {
		t.Fatalf("precondition not met: this host's block counter should already have reached the threshold: %s", sink.joined())
	}
	c := res.Report.Summary.Coverage
	if c == nil || !c.RateLimitSustained {
		t.Fatalf("rate limiting every 3rd request is sustained rate limiting, so the coverage ledger should carry rate-limit information: %+v", c)
	}
	if c.QueryProbeOffCount != 0 || len(c.QueryProbeOffHosts) != 0 {
		t.Errorf("the DOM stage did not run, so it must not report that the query string probe was switched off: %+v", c)
	}
}
