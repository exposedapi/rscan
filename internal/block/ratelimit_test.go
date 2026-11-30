package block

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The rate limit verdict table (RL1L): 429, or a 503 with a non-empty Retry-After. A
// Retry-After on any other status code does not count.
func TestRateLimitedClassificationTable(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).UTC().Format(http.TimeFormat) }
	cases := []struct {
		name   string
		status int
		ra     string // empty string = no header
		limit  bool
		wait   time.Duration
	}{
		{"429 no header", 429, "", true, 0},
		{"429 seconds", 429, "30", true, 30 * time.Second},
		{"429 zero", 429, "0", true, 0},
		{"429 with whitespace", 429, "  7 ", true, 7 * time.Second},
		{"429 over-large seconds clamped to ten minutes", 429, "999999", true, MaxRetryAfter},
		{"429 overflow-scale number", 429, "99999999999999999999999999", true, MaxRetryAfter},
		{"429 negative number", 429, "-5", true, 0},
		{"429 decimal", 429, "1.5", true, 0},
		{"429 garbage", 429, "soon", true, 0},
		{"429 future date", 429, date(90 * time.Second), true, 90 * time.Second},
		{"429 expired date", 429, date(-time.Hour), true, 0},
		{"429 far-off date clamped to ten minutes", 429, date(48 * time.Hour), true, MaxRetryAfter},
		{"503 no header = ordinary failure", 503, "", false, 0},
		{"503 empty-value header = ordinary failure", 503, " ", false, 0},
		{"503 seconds", 503, "120", true, 2 * time.Minute},
		{"503 date", 503, date(45 * time.Second), true, 45 * time.Second},
		{"503 garbage still counts as rate limited (the header itself says come back later)", 503, "later", true, 0},
		{"200 with Retry-After does not count", 200, "30", false, 30 * time.Second},
		{"301 with Retry-After does not count", 301, "30", false, 30 * time.Second},
		{"500 with Retry-After does not count", 500, "30", false, 30 * time.Second},
		{"403 does not count", 403, "", false, 0},
		{"502 with Retry-After does not count", 502, "30", false, 30 * time.Second},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.ra != "" {
			h.Set("Retry-After", c.ra)
		}
		if got := RateLimited(c.status, h); got != c.limit {
			t.Errorf("%s: RateLimited = %v, should be %v", c.name, got, c.limit)
		}
		// RetryAfter only parses the header, independent of whether the verdict is rate limited
		// (the caller reads it only when rate limited).
		if got := RetryAfter(h, now); got != c.wait {
			t.Errorf("%s: RetryAfter = %v, should be %v", c.name, got, c.wait)
		}
	}
	// A missing header map (nil) does not crash either.
	if RateLimited(200, nil) || !RateLimited(429, nil) || RateLimited(503, nil) || RetryAfter(nil, now) != 0 {
		t.Error("the verdict for a nil header map is wrong")
	}
}

// Parsing always lands within 0..ten minutes, no matter what the header says (including
// non-ASCII and over-long strings).
func TestRetryAfterAlwaysClamped(t *testing.T) {
	now := time.Now()
	for _, v := range []string{"", "0", "1", "600", "601", strings.Repeat("9", 400), "-1", "٣٠", "1e9", "0x10",
		"Mon, 02 Jan 2006 15:04:05 GMT", "Fri, 31 Dec 9999 23:59:59 GMT", "\x00", strings.Repeat("a", 10000)} {
		h := http.Header{}
		h.Set("Retry-After", v)
		if d := RetryAfter(h, now); d < 0 || d > MaxRetryAfter {
			t.Errorf("%q: RetryAfter = %v, out of range", v[:min(len(v), 20)], d)
		}
	}
}
