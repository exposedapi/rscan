package block

import (
	"net/http"
	"strings"
	"time"
)

// Rate limiting and "blocked by the WAF" are two different things, but this layer is only
// responsible for recognising it, it makes no decision at all: all the caller gets is one extra
// mark, and the existing Blocked verdict, the retries and the stop-loss thresholds are all
// unaffected.
//
// Recognising it matters: a rate limited response is the target saying "not right now", and it
// holds none of the application's own output. Booking it in the ledger as "no reflection /
// protection holds" is handing out a false "clean" verdict
// (2026-10-01, the wildcard scan of a logistics site: 400 of the fetches were 429, and 2342
// probes were booked as "no reflection").

// MaxRetryAfter is the cap on Retry-After. However long the target asks us to wait is only
// information (the scanner does not wait because of it); clamping it to within ten minutes is
// there so that the numbers in the report are not made unreadable by one outrageous header.
const MaxRetryAfter = 10 * time.Minute

// RateLimited judges whether a response means the target is rate limiting: HTTP 429, or a 503
// carrying a Retry-After header.
//
// A 503 without Retry-After is an ordinary service failure and does not count; a Retry-After on
// another status code (on a 200 or a 301, for example) does not count as rate limiting either.
// A Retry-After on a 503 counts as long as it is non-empty, no matter whether its value is
// written correctly: the header itself is the "come back later" signal, and a badly written
// value only affects RetryAfter, which then parses to 0.
func RateLimited(status int, h http.Header) bool {
	switch status {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		return strings.TrimSpace(h.Get("Retry-After")) != ""
	}
	return false
}

// RetryAfter parses the Retry-After header: a number of seconds (pure digits) or an HTTP date.
//
// Missing values and badly written ones (non-numeric, negative, an expired date) all return 0;
// an over-large number and an over-distant date are clamped at MaxRetryAfter.
// It is only information, the caller will not use it to wait. now is supplied by the caller (a
// test can fix the time).
func RetryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if isDigits(v) {
		// Ten digits or more necessarily exceeds ten minutes; check the length first, so that
		// something like ParseInt does not overflow on a huge number.
		if len(v) > 9 {
			return MaxRetryAfter
		}
		var secs int64
		for i := 0; i < len(v); i++ {
			secs = secs*10 + int64(v[i]-'0')
		}
		return clampRetry(time.Duration(secs) * time.Second)
	}
	t, err := http.ParseTime(v)
	if err != nil {
		return 0
	}
	return clampRetry(t.Sub(now))
}

func clampRetry(d time.Duration) time.Duration {
	switch {
	case d < 0:
		return 0
	case d > MaxRetryAfter:
		return MaxRetryAfter
	}
	return d
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
