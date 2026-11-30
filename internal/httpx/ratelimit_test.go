package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

func rlClient(t *testing.T, srv *httptest.Server, tune func(*config.Config)) *Client {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if tune != nil {
		tune(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg)
}

func rlGet(t *testing.T, c *Client, u string) *Response {
	t.Helper()
	r, err := c.Do(context.Background(), &model.Request{Method: http.MethodGet, URL: u})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return r
}

// The rate-limit flags on a response: a 429 counts, and so does a 503 carrying Retry-After; a 503
// with no header, and a Retry-After on any other status code, do not count.
// The Blocked verdict is unaffected (a 429 that is both short and title-less is still Blocked, and
// RateLimited is true at the same time).
func TestResponseRateLimitedFlags(t *testing.T) {
	long := "<html><head><title>x</title></head><body>" + strings.Repeat("z", 1600) + "</body></html>"
	mux := http.NewServeMux()
	reply := func(path string, status int, ra, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if ra != "" {
				w.Header().Set("Retry-After", ra)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	reply("/429-short", 429, "", "<html><body>slow down</body></html>") // short and title-less: Blocked as well
	reply("/429-long", 429, "12", long)                                 // a large page with a title: not Blocked
	reply("/429-date", 429, time.Now().Add(90*time.Second).UTC().Format(http.TimeFormat), long)
	reply("/429-garbage", 429, "soon", long)
	reply("/503-plain", 503, "", long)
	reply("/503-ra", 503, "30", long)
	reply("/503-ra-garbage", 503, "later", long)
	reply("/200-ra", 200, "30", long)
	reply("/404", 404, "", long)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := rlClient(t, srv, nil)

	cases := []struct {
		path        string
		limited     bool
		blocked     bool
		retryMin    time.Duration
		retryMax    time.Duration
		description string
	}{
		{"/429-short", true, true, 0, 0, "a 429 that is both short and title-less: both flags are true"},
		{"/429-long", true, false, 12 * time.Second, 12 * time.Second, "a 429 with a title: only rate limited"},
		{"/429-date", true, false, 80 * time.Second, 90 * time.Second, "HTTP date"},
		{"/429-garbage", true, false, 0, 0, "the value is malformed: still rate limited, RetryAfter is 0"},
		{"/503-plain", false, false, 0, 0, "a 503 with no header is an ordinary failure"},
		{"/503-ra", true, false, 30 * time.Second, 30 * time.Second, "a 503 with Retry-After"},
		{"/503-ra-garbage", true, false, 0, 0, "503 + a malformed Retry-After"},
		{"/200-ra", false, false, 0, 0, "a Retry-After on a 200 does not count as rate limited"},
		{"/404", false, false, 0, 0, "404"},
	}
	for _, tc := range cases {
		r := rlGet(t, c, srv.URL+tc.path)
		if r.RateLimited != tc.limited || r.Blocked != tc.blocked {
			t.Errorf("%s (%s): RateLimited=%v Blocked=%v, should be %v %v", tc.path, tc.description, r.RateLimited, r.Blocked, tc.limited, tc.blocked)
		}
		if tc.limited && (r.RetryAfter < tc.retryMin || r.RetryAfter > tc.retryMax) {
			t.Errorf("%s: RetryAfter = %v, should be in [%v, %v]", tc.path, r.RetryAfter, tc.retryMin, tc.retryMax)
		}
		if !tc.limited && r.RetryAfter != 0 {
			t.Errorf("%s: RetryAfter should be 0 when not rate limited, got %v", tc.path, r.RetryAfter)
		}
	}
	// The blocked counter still counts only the one that is Blocked.
	if c.Blocked() != 1 {
		t.Errorf("Blocked() = %d, should be 1 (only /429-short)", c.Blocked())
	}
}

// Rate limiting changes nothing about a request: a 429 is not retried and not waited on (one Do is
// exactly one transfer), only one unit of budget is charged, and the failure count does not move.
func TestRateLimitedResponseIsNotRetriedOrWaited(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(429)
		_, _ = w.Write([]byte("<html><head><title>429</title></head><body>no</body></html>"))
	}))
	defer srv.Close()
	c := rlClient(t, srv, func(cfg *config.Config) { cfg.Retries = 3; cfg.MaxRequests = 100 })
	c.sleep = func(ctx context.Context, d time.Duration) error {
		t.Errorf("a rate limited response should not cause any wait, yet it waited %v", d)
		return nil
	}
	start := time.Now()
	r := rlGet(t, c, srv.URL+"/x")
	if !r.RateLimited || r.Status != 429 {
		t.Fatalf("should get a rate limited response: %+v", r)
	}
	if hits.Load() != 1 || c.Sent() != 1 || c.Failures() != 0 {
		t.Errorf("one Do should be exactly one transfer, one budget unit, zero failures: hits=%d sent=%d failures=%d", hits.Load(), c.Sent(), c.Failures())
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("should not wait the 5 seconds of Retry-After")
	}
}

// Per-host counting: the hostname is lower-cased and carries no port; the total, the per-host counts
// and the Retry-After max value are all correct; everything is zero when there is no rate limiting.
func TestRateStatsPerHost(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := n.Add(1)
		if i%3 == 0 {
			w.Header().Set("Retry-After", fmt.Sprint(i))
			w.WriteHeader(429)
		}
		_, _ = w.Write([]byte("<html><head><title>t</title></head><body>ok</body></html>"))
	}))
	defer srv.Close()
	c := rlClient(t, srv, nil)

	if s := c.RateStats(); s.Requests != 0 || s.RateLimited != 0 || len(s.Hosts) != 0 {
		t.Fatalf("the snapshot should be entirely empty when no request has been sent: %+v", s)
	}
	host := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:port
	for i := 0; i < 9; i++ {
		rlGet(t, c, srv.URL+"/p")
	}
	s := c.RateStats()
	if s.Requests != 9 || s.RateLimited != 3 || s.Tracked != 1 {
		t.Fatalf("the totals are wrong: %+v", s)
	}
	if len(s.Hosts) != 1 || s.Hosts[0].Host != "127.0.0.1" || s.Hosts[0].Requests != 9 || s.Hosts[0].RateLimited != 3 {
		t.Fatalf("the per-host breakdown is wrong (the hostname should carry no port %q): %+v", host, s.Hosts)
	}
	if s.Hosts[0].RetryAfterMax != 9*time.Second {
		t.Errorf("RetryAfterMax = %v, should be 9s", s.Hosts[0].RetryAfterMax)
	}

	// control: with a server that does not rate limit, the snapshot has no host entry at all.
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	defer ok.Close()
	c2 := rlClient(t, ok, nil)
	for i := 0; i < 5; i++ {
		rlGet(t, c2, ok.URL+"/")
	}
	if s := c2.RateStats(); s.Requests != 5 || s.RateLimited != 0 || len(s.Hosts) != 0 {
		t.Errorf("there should be no host entry when there is no rate limiting: %+v", s)
	}
}

// Requests whose hostname differs only in case count as the same host.
func TestRateStatsHostNameIsLowerCased(t *testing.T) {
	var c Client
	c.rate.note("a.example.com", true, 0)
	c.rate.note(strings.ToLower("A.Example.COM"), true, 0)
	s := c.RateStats()
	if len(s.Hosts) != 1 || s.Hosts[0].RateLimited != 2 {
		t.Fatalf("%+v", s)
	}
}

// Counting is bounded: beyond 1024 hosts they are merged into the "the other hosts" bucket, the
// totals are still accurate, and the snapshot never grows without limit.
func TestRateCountersBounded(t *testing.T) {
	var r rateCounters
	const hosts = 5000
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := g; i < hosts; i += 8 {
				r.note(fmt.Sprintf("h%d.example.com", i), true, time.Duration(i)*time.Millisecond)
				r.note(fmt.Sprintf("h%d.example.com", i), false, 0)
			}
		}(g)
	}
	wg.Wait()
	s := r.snapshot()
	if s.Requests != 2*hosts || s.RateLimited != hosts {
		t.Fatalf("the totals must be accurate: %+v", struct{ R, L int64 }{s.Requests, s.RateLimited})
	}
	if s.Tracked > maxRateHosts-1 {
		t.Errorf("the number of individually tracked hosts %d exceeds the cap %d", s.Tracked, maxRateHosts-1)
	}
	if len(s.Hosts) > maxRateHosts {
		t.Errorf("the host entries in the snapshot %d exceed %d", len(s.Hosts), maxRateHosts)
	}
	var sumL, sumR int64
	var overflow *HostRate
	for i := range s.Hosts {
		sumL += s.Hosts[i].RateLimited
		sumR += s.Hosts[i].Requests
		if s.Hosts[i].Host == RateOverflowHost {
			overflow = &s.Hosts[i]
		}
	}
	if sumL != hosts || sumR != 2*hosts {
		t.Errorf("the sum of the per-host entries (including the other hosts bucket) should equal the totals: %d/%d", sumL, sumR)
	}
	if overflow == nil || overflow.RateLimited != int64(hosts-(maxRateHosts-1)) {
		t.Errorf("the other hosts bucket should take in the %d hosts that overflowed: %+v", hosts-(maxRateHosts-1), overflow)
	}
	// Ordering: the ones refused most come first, ties by hostname.
	for i := 1; i < len(s.Hosts); i++ {
		a, b := s.Hosts[i-1], s.Hosts[i]
		if a.RateLimited < b.RateLimited || (a.RateLimited == b.RateLimited && a.Host > b.Host) {
			t.Fatalf("the snapshot should be in descending order of refusals, ties by hostname: %v before %v", a.Host, b.Host)
		}
	}
}

// The extra cost per response: one map update under a leaf lock (recorded here so that "no slower
// than before" has a number to show).
func BenchmarkRateNoteParallel(b *testing.B) {
	var r rateCounters
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			r.note(hosts[i&3], i%50 == 0, 0)
			i++
		}
	})
}

// control: the one local round trip every request has to pay for anyway (rate-limit counting is
// negligible next to it).
func BenchmarkDoLocalRoundTrip(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html></html>")) }))
	defer srv.Close()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		b.Fatal(err)
	}
	c := New(cfg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Do(context.Background(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/"}); err != nil {
			b.Fatal(err)
		}
	}
}
