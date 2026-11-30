package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// A stale session token that arrives first and fails must not burn the dedup slot for nothing.
//
// The fed seeds (--url-file, the archives) often carry a ;jsessionid= that expired long ago: that
// one is fetched first and comes back from the server as a 403. If the one with the valid token
// that is linked out of the correct session afterwards is then blocked because "this page has
// already been seen", the whole private area cannot be fetched -- less than before the change
// (before the change every variant was fetched once).
func TestStaleSessionSeedDoesNotShadowTheValidLink(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=VALID">list</a></body></html>`)
		case strings.HasPrefix(p, "/app/list"):
			if !strings.Contains(p, "jsessionid=VALID") {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "session expired")
				return
			}
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cw := rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, cc *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=DEAD"}
	})

	got := strings.Join(hl.all(), " ")
	if !strings.Contains(got, "/app/list;jsessionid=DEAD") {
		t.Fatalf("test precondition not met: the seed with the stale token should be fetched first: %v", hl.all())
	}
	if !strings.Contains(got, "/app/list;jsessionid=VALID") {
		t.Fatalf("the link with the valid token was blocked by the one with the stale token: %v", hl.all())
	}
	if !strings.Contains(got, "/app/private;jsessionid=VALID") {
		t.Errorf("the private area should have been fetched: %v", hl.all())
	}
	// the failing variant is fetched only once and is not re-fetched over and over
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "jsessionid=DEAD") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the expired link should be fetched only once, got %d times", n)
	}
	_ = cw
}

// control: a URL that succeeded holds its slot as before -- a site that swaps in a new token on
// every link is still fetched only once (the amplification is blocked).
func TestSuccessfulTokenVariantsStillDedupe(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 0; i < 10; i++ {
			fmt.Fprintf(&b, `<a href="/s%c;jsessionid=T%d%d">x</a>`, 'a'+i, len(hl.all()), i)
		}
		b.WriteString("</body></html>")
		fmt.Fprint(w, b.String())
	}))
	t.Cleanup(srv.Close)
	rcCrawl(t, []string{srv.URL + "/"}, nil)
	if got := len(hl.all()); got > 30 {
		t.Errorf("a site that swaps in a new token on every link should be blocked by the dedup, yet %d requests were sent", got)
	}
}

// A transport error (the connection is cut) has to release the slot as well, not only a status
// code >= 400.
//
// If the one with the stale token lands on a backend that cuts connections, then without a release
// on the error path the slot is burned for nothing, and the one linked out of the valid session
// afterwards (here it only turns up on the next level) is shut out.
// There is no same-batch spare here: the valid variant only turns up on the next level, and only
// releasing the slot lets it in.
func TestTransportErrorReleasesTheSessionKey(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Connection", "close")
		p := r.URL.Path
		switch {
		case p == "/":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=DEAD">d</a><a href="/hub">hub</a></body></html>`)
		case p == "/hub":
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=VALID">v</a></body></html>`)
		case strings.Contains(p, "jsessionid=DEAD"):
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close() // no response at all: what the client gets is a transport error, not a status code
			}
		case strings.HasPrefix(p, "/app/list"):
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		case strings.HasPrefix(p, "/app/private"):
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
		cfg.Retries = 0
	})
	if !hl.has("/app/list;jsessionid=DEAD") {
		t.Fatalf("test precondition not met: the stale variant should be fetched first: %v", hl.all())
	}
	if !hl.has("/app/list;jsessionid=VALID") || !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("the slot was not released after the transport error, the valid variant on the later level was blocked: %v", hl.all())
	}
}

// A variant that has failed is not re-fetched when a page links to it again (deadVariant takes
// part in the dedup inside collect).
//
// The slot is released on failure, and seenURL on its own cannot block the same expired link: if
// every page of a site carries an expired ;jsessionid= link in its footer, every level would take
// it for a "new slot" and fetch it again. Before the change the same URL was fetched only once.
// (In the original test the expired URL only appeared in the seeds and was never linked to again
// by a page, so this dedup branch had never been touched.)
func TestRelinkedDeadVariantIsNotRefetched(t *testing.T) {
	hl := &rcHits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hl.add(r.URL.RequestURI())
		w.Header().Set("Content-Type", "text/html")
		p := r.URL.Path
		switch {
		case p == "/":
			// the page links to that expired variant again and gives the valid variant at the same time
			fmt.Fprint(w, `<html><body><a href="/app/list;jsessionid=DEAD">d</a><a href="/app/list;jsessionid=VALID">v</a></body></html>`)
		case strings.Contains(p, "jsessionid=DEAD"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `<html><head><title>Not Found</title></head><body>expired</body></html>`)
		case strings.HasPrefix(p, "/app/list"):
			fmt.Fprint(w, `<html><body><a href="/app/private;jsessionid=VALID?x=1">p</a></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>private area</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)

	rcCrawl(t, []string{srv.URL + "/"}, func(cfg *config.Config, c *Crawler) {
		cfg.SeedURLs = []string{srv.URL + "/app/list;jsessionid=DEAD"}
	})
	n := 0
	for _, h := range hl.all() {
		if strings.Contains(h, "jsessionid=DEAD") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the expired variant should be fetched only once even when a page links to it again, got %d times: %v", n, hl.all())
	}
	if !hl.has("/app/private;jsessionid=VALID?x=1") {
		t.Errorf("the valid variant should reach the private area as usual: %v", hl.all())
	}
}

// deadVariant has a hard cap (maxDeadVariants): once it is full nothing more is recorded and no
// slot is released any more, falling back to first come first served.
//
// When the session tokens of a whole site are broken, every failing URL records one entry in it;
// without a cap it would grow without bound along with the number of failures.
// Failure number maxDeadVariants+1 holds its slot as before (the behaviour is the same as before
// the change), it is simply no longer recorded.
func TestDeadVariantRecordIsCapped(t *testing.T) {
	c := rcBare(t)
	var last string
	for i := 0; i <= maxDeadVariants; i++ { // one more than the cap
		last = fmt.Sprintf("http://a.example.com/p%d;jsessionid=T%d", i, i)
		c.seenURL[sessionKey(last)] = true // as if collect had already let it through
		c.releaseSessionKey(last)
	}
	if got := len(c.deadVariant); got != maxDeadVariants {
		t.Errorf("deadVariant recorded %d entries, cap %d", got, maxDeadVariants)
	}
	if c.deadVariant[last] {
		t.Error("a failing variant beyond the cap should no longer be recorded")
	}
	if !c.seenURL[sessionKey(last)] {
		t.Error("no slot is released beyond the cap: failure number maxDeadVariants+1 should still be holding it (first come first served)")
	}
	// the ones within the cap are released as before
	if c.seenURL[sessionKey("http://a.example.com/p0;jsessionid=T0")] {
		t.Error("a failing variant within the cap should already have released its slot")
	}
}
