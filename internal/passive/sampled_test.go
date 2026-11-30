package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// When every page fetch fails it must report an error; it must never quietly return empty.
//
// This is the same class of trap this codebase has walked into again and again: an empty result
// looks the same as "the target really has nothing". When rate limited, all twenty-four pages are
// wiped out, and if only an empty slice were returned the layer above would take it as "the
// archive has no record", the scan would run to completion as usual and give "no vulnerabilities
// found" -- a false conclusion with not a single sign suggesting it cannot be trusted. It has been
// seen measured: after the page-fetch concurrency was turned up to eight, the whole Wayback source
// went to zero, and nothing in the report looked out of the ordinary.
func TestSampledReportsFailureWhenEveryPageFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	restoreDelays, restoreBase := retryDelays, cdxBaseOverride
	retryDelays = []time.Duration{time.Millisecond}
	cdxBaseOverride = srv.URL
	defer func() { retryDelays, cdxBaseOverride = restoreDelays, restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 500)
	if err == nil {
		t.Fatal("when every page fails it must report an error, it must not quietly return empty")
	}
	if len(out) != 0 {
		t.Errorf("no data should be returned on failure, got %d", len(out))
	}
	if !strings.Contains(err.Error(), "all failed") {
		t.Errorf("the error message must make clear that the page fetches all failed, got: %v", err)
	}
}

// When only some of the pages go down, the data already obtained must not be given up.
//
// Occasional timeouts from the archive service are far too common; dropping the results of the
// other twenty-odd pages for the sake of one or two is a plain pessimisation.
func TestSampledKeepsPartialResults(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Fail every other request
		if atomic.AddInt32(&n, 1)%2 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("https://a.com/p?q=1\nhttps://a.com/p2?q=2"))
	}))
	defer srv.Close()

	restoreDelays, restoreBase := retryDelays, cdxBaseOverride
	retryDelays = nil // no retries, let half of them fail outright
	cdxBaseOverride = srv.URL
	defer func() { retryDelays, cdxBaseOverride = restoreDelays, restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 500)
	if err != nil {
		t.Fatalf("it should not fail as a whole when some of the pages succeed: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("the results of the pages that succeeded should be kept")
	}
}

// The row cap has to be spread out across the pages; it must not be eaten up by the first few.
//
// The consequence of it being eaten up is that the pages after that are sampled for nothing -- the
// sampling falls back to looking only at the first half of the keyspace, which is exactly the
// problem this change set out to solve.
func TestSampledSpreadsRowBudgetAcrossPages(t *testing.T) {
	var pagesSeen sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pagesSeen.Store(r.URL.Query().Get("page"), true)
		// Every page tries to spit out far more rows than the quota
		var b strings.Builder
		for i := 0; i < waybackRowsPerPage*3; i++ {
			b.WriteString("https://a.com/p")
			b.WriteString(itoa(i))
			b.WriteString("?q=1")
			b.WriteByte('\n')
		}
		w.Write([]byte(b.String()))
	}))
	defer srv.Close()

	restoreBase := cdxBaseOverride
	cdxBaseOverride = srv.URL
	defer func() { cdxBaseOverride = restoreBase }()

	out, err := waybackSampled(context.Background(), srv.Client(), "*.a.com/*", 5000)
	if err != nil {
		t.Fatalf("it should not fail: %v", err)
	}
	if len(out) > maxPerSource {
		t.Errorf("the total row count %d exceeds the single-source cap %d", len(out), maxPerSource)
	}

	count := 0
	pagesSeen.Range(func(_, _ any) bool { count++; return true })
	// If the quota is eaten up by the first few pages, the number of pages requested will be
	// noticeably smaller than the number of pages sampled
	if count < waybackPageSamples/2 {
		t.Errorf("only %d pages were requested, the sampling should have covered %d -- the row budget was eaten up by the first few pages",
			count, waybackPageSamples)
	}
}
