package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// The done-page registration of parallel DOM must use the same key as c.pages / jsParams (the
// lowercased landing), it must not use resp.URL.
//
// Why this one needs a guard of its own: an uppercase hostname on a redirect landing is very common
// in enterprise environments (IIS / NetBIOS, a 302 to http://INTRANET01/...). Every URL that goes
// out has been through normalizeURL (the hostname is already lowercase), but the **redirect
// landing** is the final URL the HTTP client hands back, and it is not normalised -- that is the
// only source of uppercase.
// The consequences of the keys not matching are completely silent:
//   - jsParams stores by landing (lowercase) while DonePage.URL carries uppercase ⇒ the early stage
//     looks up by the uppercase key and cannot find the parameter names mined from this page, so
//     the real names are all lost and only the site-wide fallback names are left;
//   - the post-crawl BuildDOMTargets builds its targets by c.pages (lowercase) ⇒ the same page is
//     treated as two targets, and the wrap-up stage re-tests it as a new page that has "no ledger
//     entry" (a wasted browser round).
//
// The visit sequence, the discovery count and the block count all three show no difference, so
// only this test can catch it.
// Change the key in noteDonePage back to resp.URL and this test must go red.
func TestDOMFeedKeysUseLoweredLanding(t *testing.T) {
	mux := http.NewServeMux()
	var port string
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var x = getParameterByName('land_name'); document.title = x;`)
	})
	// the landing page: it carries a script, so it writes jsParams -- otherwise the key comparison would have nothing to compare.
	mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script><a href="/landing?q=1">x</a></body></html>`)
	})
	// the redirect page: the hostname in Location deliberately carries uppercase, to simulate a 302 in an IIS/NetBIOS environment.
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://LOCALHOST:"+port+"/landing", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port = u.Port()

	// httptest listens on 127.0.0.1 only; localhost does not necessarily resolve to it on this machine.
	// If it cannot be reached, skip, rather than letting the test go falsely green while "the landing page was never fetched at all".
	probe, perr := http.Get("http://localhost:" + port + "/landing")
	if perr != nil {
		t.Skipf("localhost cannot reach the httptest listen address, skipping: %v", perr)
	}
	probe.Body.Close()

	cfg := config.Default()
	cfg.Targets = []string{"http://localhost:" + port + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 4
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	c.EnableDOMFeed()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	_, pages, _, _ := c.DOMFeedSince(0, 0)
	if len(pages) == 0 {
		t.Fatal("not a single done page was registered, the test is meaningless")
	}
	crawled := map[string]bool{}
	for _, p := range c.Pages() {
		crawled[stripFragmentURL(p)] = true
	}
	scriptParams := c.ScriptParams()

	// first confirm that this run really did fetch that redirect landing (otherwise the assertions below pass under any implementation).
	var sawLanding bool
	for _, dp := range pages {
		if strings.HasSuffix(strings.ToLower(dp.URL), "/landing") {
			sawLanding = true
			break
		}
	}
	if !sawLanding {
		t.Fatalf("the redirect landing /landing was not fetched, this run did not cover the uppercase-host path; registered: %v", doneURLs(pages))
	}

	for _, dp := range pages {
		pu, perr := url.Parse(dp.URL)
		if perr != nil {
			t.Errorf("the registered URL cannot be parsed: %s", dp.URL)
			continue
		}
		if strings.ToLower(pu.Host) != pu.Host {
			t.Errorf("the hostname in DonePage.URL carries uppercase (it should use the lowercased landing): %s", dp.URL)
		}
		// the registered key must be exactly the key in the crawl list, otherwise BuildDOMTargets splits the same page into two targets.
		if !crawled[dp.URL] {
			t.Errorf("DonePage.URL is not in Pages(), the keys do not match: %s (Pages: %v)", dp.URL, c.Pages())
		}
		// if parameter names were mined from this page, they must be findable by the same key (that is exactly how the early stage looks them up).
		if len(dp.Mined) > 0 {
			if _, ok := scriptParams[dp.URL]; !ok {
				t.Errorf("ScriptParams cannot be found by DonePage.URL, the keys do not match: %s", dp.URL)
			}
		}
	}
}

func doneURLs(pages []DonePage) []string {
	out := make([]string, 0, len(pages))
	for _, p := range pages {
		out = append(out, p.URL)
	}
	return out
}
