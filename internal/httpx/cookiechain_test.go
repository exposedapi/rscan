package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

// newTestClient builds a client pointing at target: rate limiting off, no retries by default, adjusted by mut when needed.
func newTestClient(t *testing.T, target string, mut func(*config.Config)) *Client {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	cfg.Retries = 0
	cfg.Timeout = 10 * time.Second
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return New(cfg)
}

// hitLog records every request the server received, so that "how many real requests were actually sent" can be asserted.
type hitLog struct {
	mu    sync.Mutex
	lines []string
}

func (h *hitLog) add(s string) {
	h.mu.Lock()
	h.lines = append(h.lines, s)
	h.mu.Unlock()
}

func (h *hitLog) all() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.lines...)
}

func (h *hitLog) count() int { return len(h.all()) }

func (h *hitLog) reset() {
	h.mu.Lock()
	h.lines = nil
	h.mu.Unlock()
}

// strBox is a locked string slot: the server handler goroutine writes it and the test goroutine reads it, without relying on a network round trip to synchronise "by chance".
type strBox struct {
	mu sync.Mutex
	s  string
}

func (b *strBox) set(s string) {
	b.mu.Lock()
	b.s = s
	b.mu.Unlock()
}

func (b *strBox) get() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.s
}

// cookieItems splits a Cookie header into individual items, so it is easy to assert on "how many times it appears".
func cookieItems(hdr string) []string {
	var out []string
	for _, p := range strings.Split(hdr, ";") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func countItem(hdr, item string) int {
	n := 0
	for _, it := range cookieItems(hdr) {
		if it == item {
			n++
		}
	}
	return n
}

// A site that sets a cookie first, then 302s back to the same URL, and only lets you through once the cookie is carried, must be fetchable.
//
// With no cookie jar in the client such a site never receives the cookie: once the 8-hop cap is reached the whole thing fails,
// one fetch fires off 8 real requests for nothing while only 1 is charged to the budget, 24 of them when Retries=2,
// and the page count is still 0 -- the sites down this road were missed entirely.
func TestCookieLoopSiteIsFetched(t *testing.T) {
	var hits hitLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := r.Cookie("sid")
		hits.add(fmt.Sprintf("%s cookie=%v", r.URL.RequestURI(), err == nil))
		if err != nil {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
			http.Redirect(w, r, r.URL.RequestURI(), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) { cfg.Retries = 2 })
	resp, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/app?x=1"})
	if err != nil {
		t.Fatalf("crawl of the cookie redirect site failed (the server received %d requests in all): %v", hits.count(), err)
	}
	if resp.Status != 200 || resp.Text() != "<html>ok</html>" {
		t.Fatalf("should get the page after being let through, got %d %q", resp.Status, resp.Text())
	}
	if got := hits.all(); len(got) != 2 || got[0] != "/app?x=1 cookie=false" || got[1] != "/app?x=1 cookie=true" {
		t.Errorf("there should be exactly two hops (set the cookie, come back carrying it), got %v", got)
	}
	// the budget measure is unchanged: one attempt is charged one unit
	if c.Sent() != 1 || c.Failures() != 0 {
		t.Errorf("the budget ledger should be sent=1 failures=0, got sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// Neither the redirect hop cap nor the budget ledger may change because cookies are now in play: when the server sets a new cookie
// on every hop but never lets you through, it is still truncated at the 8th hop, and one attempt is still charged only one budget unit.
func TestRedirectLimitAndBudgetUnchangedByCookies(t *testing.T) {
	var hits hitLog
	var seq atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(r.URL.Path)
		http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("c%d", seq.Add(1)), Value: "v", Path: "/"})
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) { cfg.Retries = 1 })
	_, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/loop"})
	if err == nil || !strings.Contains(err.Error(), "too many redirect hops") {
		t.Fatalf("a redirect chain that never lets you through should fail at the hop cap, got err=%v", err)
	}
	// 2 attempts (Retries=1) × 8 hops each
	if got := hits.count(); got != 16 {
		t.Errorf("the redirect cap should stay at 8 hops per attempt, so 2 attempts should make 16 requests in all, got %d", got)
	}
	if c.Sent() != 2 || c.Failures() != 2 {
		t.Errorf("the budget should still be charged per attempt, sent=2 failures=2, got sent=%d failures=%d", c.Sent(), c.Failures())
	}
}

// No state at all may cross requests: a cookie set by the previous request must not appear on the next one.
//
// A shared cookie jar would make concurrent detection requests carry each other's sessions, and the reflection behaviour would change with it,
// and it would also fight with cookie injection points and cfg.Cookies -- so the jar may live only inside one redirect chain.
func TestChainCookiesDoNotCrossRequests(t *testing.T) {
	var hits hitLog
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.add(fmt.Sprintf("%s Cookie=%q", r.URL.Path, r.Header.Get("Cookie")))
		switch r.URL.Path {
		case "/plain":
			// a 200 sets the cookie directly, no redirect
			http.SetCookie(w, &http.Cookie{Name: "track", Value: "1", Path: "/"})
		case "/set":
			if _, err := r.Cookie("sid"); err != nil {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc", Path: "/"})
				http.Redirect(w, r, "/set", http.StatusFound)
			}
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	do := func(path string) {
		t.Helper()
		if _, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + path}); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}

	do("/plain")
	do("/plain")
	want := []string{`/plain Cookie=""`, `/plain Cookie=""`}
	if got := hits.all(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("a cookie set by a response that does not redirect should not be carried into the next request, got %v", got)
	}

	// redirect chain: the first hop of every Do must be clean
	hits.reset()
	do("/set")
	do("/set")
	want = []string{`/set Cookie=""`, `/set Cookie="sid=abc"`, `/set Cookie=""`, `/set Cookie="sid=abc"`}
	if got := hits.all(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the two calls should each start from an empty cookie, got %v", got)
	}

	// concurrency: each chain sees only its own cookies, and the first hop never carries a cookie
	hits.reset()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do("/set")
		}()
	}
	wg.Wait()
	clean, carried := 0, 0
	for _, h := range hits.all() {
		switch h {
		case `/set Cookie=""`:
			clean++
		case `/set Cookie="sid=abc"`:
			carried++
		default:
			t.Errorf("a request shape appeared that should not exist: %s", h)
		}
	}
	if clean != 8 || carried != 8 {
		t.Errorf("8 concurrent chains should each be 1 clean request + 1 request carrying a cookie, got clean=%d carried=%d", clean, carried)
	}
}

// The explicit Cookie header (cfg.Cookies / a cookie injection point in the request header) must be kept verbatim across the whole redirect chain,
// neither lost nor duplicated; the cookies the server sets along the way only top up the names the request does not have yet.
//
// What this one guards is a pitfall measured in practice: when a Jar is hung on the http.Client directly, as soon as the server resets
// in a redirect some cookie that was already in the request header, the standard library rebuilds the Cookie header from "the table of successfully parsed cookies" --
// an injection payload with quotes in its value does not parse and is dropped, and a same-named item is replaced by the server's value.
// Cookie injection points would quietly stop working over the second half of the redirect chain, which is a negative optimisation and is not allowed.
func TestExplicitCookieHeaderSurvivesRedirectChain(t *testing.T) {
	const payload = `theme=<img src=x onerror="alert(1)">`

	cases := []struct {
		name     string
		explicit string   // the explicit Cookie header
		setOnHop []string // the Set-Cookie sent in the response from /start
		// the items appended after the explicit header in the Cookie header that should be seen on /next (order does not matter)
		wantExtra []string
		// items that must never appear on /next
		wantAbsent []string
	}{
		{
			name:      "server sets a differently named cookie: the explicit items are all there, the new one is topped up after them",
			explicit:  "a=1; sid=old",
			setOnHop:  []string{"b=2; Path=/"},
			wantExtra: []string{"b=2"},
		},
		{
			name:       "server resets a same-named cookie: the explicit item is kept verbatim, neither replaced nor duplicated",
			explicit:   "a=1; sid=old",
			setOnHop:   []string{"sid=new; Path=/", "b=2; Path=/"},
			wantExtra:  []string{"b=2"},
			wantAbsent: []string{"sid=new"},
		},
		{
			name:       "cookie injection point whose payload has quotes + the server reset another explicit cookie: the payload must not be lost",
			explicit:   "sid=old; " + payload,
			setOnHop:   []string{"sid=new; Path=/"},
			wantAbsent: []string{"sid=new"},
		},
		{
			name:     "server sets no cookie at all: identical to before the change, byte for byte the same",
			explicit: "a=1; " + payload,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var first, second strBox
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/start":
					first.set(r.Header.Get("Cookie"))
					for _, sc := range tc.setOnHop {
						w.Header().Add("Set-Cookie", sc)
					}
					http.Redirect(w, r, "/next", http.StatusFound)
				case "/next":
					second.set(r.Header.Get("Cookie"))
				}
			}))
			defer srv.Close()

			// both channels must be verified: cfg.Cookies (ApplyAuth) and the Cookie header the request brings itself (the injection point)
			for _, via := range []string{"cfg.Cookies", "request header"} {
				first.set("")
				second.set("")
				c := newTestClient(t, srv.URL+"/", func(cfg *config.Config) {
					if via == "cfg.Cookies" {
						cfg.Cookies = tc.explicit
					}
				})
				req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/start"}
				if via == "request header" {
					req.Headers = http.Header{"Cookie": []string{tc.explicit}}
				}
				if _, err := c.Do(t.Context(), req); err != nil {
					t.Fatalf("[%s] %v", via, err)
				}
				got1, got2 := first.get(), second.get()
				if got1 != tc.explicit {
					t.Errorf("[%s] the Cookie header on the first hop must be byte for byte identical to the explicit value\n  want %q\n  got  %q", via, tc.explicit, got1)
				}
				if !strings.HasPrefix(got2, tc.explicit) {
					t.Errorf("[%s] on the subsequent redirects the explicit Cookie header must stay verbatim at the very front\n  want prefix %q\n  got         %q", via, tc.explicit, got2)
				}
				rest := strings.TrimPrefix(got2, tc.explicit)
				extra := cookieItems(rest)
				if len(extra) != len(tc.wantExtra) {
					t.Errorf("[%s] the appended items should be %v, got %v", via, tc.wantExtra, extra)
				}
				for _, w := range tc.wantExtra {
					if countItem(rest, w) != 1 {
						t.Errorf("[%s] the appended item %q should appear exactly once: %q", via, w, got2)
					}
				}
				for _, a := range tc.wantAbsent {
					if strings.Contains(got2, a) {
						t.Errorf("[%s] %q should not appear: %q", via, a, got2)
					}
				}
			}
		})
	}
}

// Accumulation across hops: a cookie set on hop 1 is still there on hop 3, and each appears only once.
func TestChainCookiesAccumulateAcrossHops(t *testing.T) {
	var last strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.SetCookie(w, &http.Cookie{Name: "x", Value: "1", Path: "/"})
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.SetCookie(w, &http.Cookie{Name: "y", Value: "2", Path: "/"})
			http.Redirect(w, r, "/c", http.StatusFound)
		case "/c":
			last.set(r.Header.Get("Cookie"))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/a", Headers: http.Header{"Cookie": []string{"k=v"}}}
	if _, err := c.Do(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	for _, it := range []string{"k=v", "x=1", "y=2"} {
		if countItem(last.get(), it) != 1 {
			t.Errorf("hop 3 should carry %q exactly once, got Cookie=%q", it, last.get())
		}
	}
}

// The jar lets cookies through by their own scope rules, rather than stuffing everything it received into every later hop:
// one whose Path does not match should not be carried out, and an expired one (deleted by the server with Max-Age<0) should not be carried any more either.
func TestChainCookiesRespectPathAndExpiry(t *testing.T) {
	var atOther, atApp strBox
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.SetCookie(w, &http.Cookie{Name: "p", Value: "1", Path: "/app"})
			http.SetCookie(w, &http.Cookie{Name: "gone", Value: "1", Path: "/", MaxAge: -1})
			http.SetCookie(w, &http.Cookie{Name: "ok", Value: "1", Path: "/"})
			http.Redirect(w, r, "/other", http.StatusFound)
		case "/other":
			atOther.set(r.Header.Get("Cookie"))
			http.Redirect(w, r, "/app/x", http.StatusFound)
		case "/app/x":
			atApp.set(r.Header.Get("Cookie"))
		}
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL+"/", nil)
	if _, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: srv.URL + "/start"}); err != nil {
		t.Fatal(err)
	}
	if got := atOther.get(); got != "ok=1" {
		t.Errorf("/other should carry only ok=1, which has Path=/ and has not expired, got %q", got)
	}
	if got := atApp.get(); countItem(got, "p=1") != 1 || countItem(got, "ok=1") != 1 || strings.Contains(got, "gone=") {
		t.Errorf("/app/x should carry p=1 and ok=1 once each and not the expired gone, got %q", got)
	}
}

// A redirect that jumps out of the authorised range is still stopped, and the cookies from along the way do not go out with it.
func TestOutOfScopeRedirectStillStopsWithCookies(t *testing.T) {
	var outHits atomic.Int64
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outHits.Add(1)
	}))
	defer out.Close()
	ou, _ := url.Parse(out.URL)
	// what is authorised is 127.0.0.1; "localhost" is outside the range, but it points at the same local service
	outside := "http://localhost:" + ou.Port() + "/steal"

	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "secret", Path: "/"})
		http.Redirect(w, r, outside, http.StatusFound)
	}))
	defer in.Close()

	c := newTestClient(t, in.URL+"/", func(cfg *config.Config) { cfg.AllowSubdoms = false })
	resp, err := c.Do(t.Context(), &model.Request{Method: http.MethodGet, URL: in.URL + "/start"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound {
		t.Errorf("a redirect out of range should stop at the 302 response, got %d", resp.Status)
	}
	if outHits.Load() != 0 {
		t.Errorf("a host out of range should receive no request at all, got %d", outHits.Load())
	}
}
