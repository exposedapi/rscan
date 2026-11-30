package passive

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Throttling status codes must be retried, the rest must not.
//
// Telling these two apart matters: when the archive service is pressed too hard it answers 503,
// which means "too busy right now" and is fine after a wait; whereas 404 and 403 say there is
// something wrong with the request itself, and retrying only hits somebody else one more time for
// nothing.
func TestTransientOnlyCoversThrottling(t *testing.T) {
	retry := []int{429, 502, 503, 504}
	give := []int{400, 401, 403, 404, 410, 500}

	for _, c := range retry {
		if !(statusError{Code: c}).Transient() {
			t.Errorf("status code %d is a throttling one, it should be retried", c)
		}
	}
	for _, c := range give {
		if (statusError{Code: c}).Transient() {
			t.Errorf("status code %d is not a throttling one, it should not be retried", c)
		}
	}
}

// It has to be able to come round again on its own after being rate limited, rather than letting
// the whole source go to zero.
//
// This one guards against an incident that was measured: raising the page-fetch concurrency from
// four to eight made Wayback answer 503 outright, and the historical URL source of that scan got
// not a single record. The source was gone, the scan still ran to completion as usual, and in the
// end it said "no vulnerabilities found" -- the conclusion was false, and there was no way to see
// what was wrong.
func TestRetryRecoversFromThrottle(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("https://a.example.com/x?q=1"))
	}))
	defer srv.Close()

	// The real backoff waits twenty-odd seconds, so the test swaps in a very short interval
	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	body, err := getTextRetry(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("the retry should succeed after two 503s, got a failure: %v", err)
	}
	if body != "https://a.example.com/x?q=1" {
		t.Errorf("the content fetched back is wrong: %q", body)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Errorf("there should be 3 requests in total (2 rate limited + 1 successful), got %d", got)
	}
}

// An error that is not throttling must be given up on at once; it must not keep hammering
// somebody's 404.
func TestRetryGivesUpOnPermanentError(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	if _, err := getTextRetry(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("404 should fail outright")
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Errorf("404 should be requested only 1 time, got %d", got)
	}
}

// The number of retries must have a cap; even when rate limited continuously it has to stop.
func TestRetryStopsAfterMaxAttempts(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = restore }()

	if _, err := getTextRetry(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("when rate limited continuously it should fail in the end")
	}
	want := int32(len(retryDelays) + 1)
	if got := atomic.LoadInt32(&hits); got != want {
		t.Errorf("there should be %d requests in total, got %d", want, got)
	}
}

// When the layer above cancels it has to stop at once, not sit waiting inside the backoff.
func TestRetryHonoursContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	restore := retryDelays
	retryDelays = []time.Duration{time.Hour, time.Hour, time.Hour}
	defer func() { retryDelays = restore }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		getTextRetry(ctx, srv.Client(), srv.URL)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still stuck in the backoff after the context was cancelled")
	}
}
