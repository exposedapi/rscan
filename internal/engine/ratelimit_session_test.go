package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/scanner"
)

// The login-credential check: a rate limited error page shows nothing of the login state, so the
// false conclusion "the credentials did not work" must not be drawn from it.
// Both requests are still sent as before (a rate limit on the first does not skip the second), only
// the conclusion becomes no conclusion.
func TestCheckSessionRateLimitedIsInconclusive(t *testing.T) {
	run := func(handler func(n int, w http.ResponseWriter, r *http.Request)) (scanner.SessionState, int64, []string) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler(int(hits.Add(1)), w, r)
		}))
		defer srv.Close()
		cfg := config.Default()
		cfg.Targets = []string{srv.URL + "/"}
		cfg.Cookies = "sid=abc"
		cfg.RateLimit = 0
		if err := cfg.Compile(); err != nil {
			t.Fatal(err)
		}
		var logs []string
		st := checkSession(t.Context(), cfg, httpx.New(cfg), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
		return st, hits.Load(), logs
	}
	limited := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(429)
		fmt.Fprint(w, "<html><head><title>429</title></head><body>"+strings.Repeat("slow down. ", 160)+"</body></html>")
	}
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(r.Header.Get("Cookie"), "sid=abc") {
			fmt.Fprint(w, `<html><body><a href="/logout">logout</a> 我的账户</body></html>`)
		} else {
			fmt.Fprint(w, "<html><body>请登录 sign in</body></html>")
		}
	}

	// The first one is rate limited: the second is still sent (the request sequence is unchanged),
	// the conclusion is no conclusion, and the log explains why.
	st, hits, logs := run(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			limited(w)
			return
		}
		page(w, r)
	})
	if st != scanner.SessionNone || hits != 2 || !strings.Contains(strings.Join(logs, "\n"), "could not verify the login credentials: the target is rate limiting (HTTP 429)") {
		t.Errorf("first one rate limited: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// The second one is rate limited.
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 2 {
			limited(w)
			return
		}
		page(w, r)
	})
	if st != scanner.SessionNone || hits != 2 || len(logs) != 1 {
		t.Errorf("second one rate limited: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// Both are rate limited: it is said only once.
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) { limited(w) })
	if st != scanner.SessionNone || hits != 2 || len(logs) != 1 {
		t.Errorf("both rate limited: state=%v hits=%d logs=%q", st, hits, logs)
	}
	// control: no rate limiting, the credentials work, same as before.
	st, hits, logs = run(func(n int, w http.ResponseWriter, r *http.Request) { page(w, r) })
	if st != scanner.SessionActive || hits != 2 || strings.Contains(strings.Join(logs, "\n"), "rate limit") {
		t.Errorf("no rate limiting: state=%v hits=%d logs=%q", st, hits, logs)
	}
}
