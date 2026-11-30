package verify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Real-browser test (skipped in short mode, run only in a separate locked run): parallel DOM's
// background page loads are opened in a separate browser context, so the taints the hook seeds into
// storage / cookies are not read by crawl rendering or by the default flow's page loads.

type taintSite struct {
	srv *httptest.Server
	mu  sync.Mutex
	// cookies records the Cookie header the page requests carried
	cookies []string
}

func newTaintSite(t *testing.T) *taintSite {
	t.Helper()
	s := &taintSite{}
	mux := http.NewServeMux()
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.cookies = append(s.cookies, r.Header.Get("Cookie"))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		// the page reads localStorage / sessionStorage / cookie and writes them into the title: the
		// title is "what this page load saw"
		fmt.Fprint(w, `<!doctype html><html><head><title>t</title></head><body>
<script>
var ls = ""; var ss = ""; var ck = "";
try { ls = localStorage.getItem("user") || ""; } catch (e) {}
try { ss = sessionStorage.getItem("user") || ""; } catch (e) {}
try { ck = document.cookie || ""; } catch (e) {}
document.title = "ls=" + ls + ";ss=" + ss + ";ck=" + ck;
</script></body></html>`)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *taintSite) cookiesSince(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cookies[n:]...)
}

func (s *taintSite) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cookies)
}

func TestBackgroundVisitDoesNotContaminateDefaultContext(t *testing.T) {
	b, _, _ := newBrowser(t)
	site := newTaintSite(t)
	url := site.srv.URL + "/page"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bg := WithBackground(ctx)

	const bgTaint = "BGTAINTxq11"
	const defTaint = "DEFTAINTxq22"

	// Control: for a page load in the default context that carries sources, what the hook seeds
	// stays in the profile directory and later page loads can read it --
	// which is exactly why parallel DOM needs isolation (crawl rendering would read the taints DOM
	// detection seeded).
	if _, err := b.VisitWithSources(ctx, url, "", SourceTaints{Storage: defTaint, Cookie: defTaint}); err != nil {
		t.Fatal(err)
	}
	res, err := b.Visit(ctx, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Title, defTaint) {
		t.Logf("the control observed no residue in the default context (title %q): the need for isolation cannot be demonstrated directly here, but the assertions below still hold", res.Title)
	} else {
		t.Logf("control: there really is residue in the default context -> %s", res.Title)
	}

	// The background page load: this page load of its own can see the taint (the hook works as
	// usual in the separate context) ...
	n0 := site.count()
	bres, err := b.VisitWithSources(bg, url, "", SourceTaints{Storage: bgTaint, Cookie: bgTaint})
	if err != nil {
		t.Fatalf("the background page load failed: %v", err)
	}
	if !strings.Contains(bres.Title, bgTaint) {
		t.Fatalf("the hook should seed the sources as usual inside a background page load: title %q", bres.Title)
	}
	if !b.pool.cur.hasBackgroundContext() {
		t.Fatal("after the first background page load there should be a separate browser context")
	}

	// ... background page loads share this context among themselves (the same way state is shared
	// between DOM page loads in the default flow)
	b2, err := b.Visit(bg, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b2.Title, bgTaint) {
		t.Errorf("background page loads should share state among themselves: %q", b2.Title)
	}

	// ... but crawl rendering and page loads in the default context cannot read it.
	capt, err := b.CaptureNetwork(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(capt.Title, bgTaint) {
		t.Errorf("crawl rendering read a taint seeded by a background page load: %q", capt.Title)
	}
	plain, err := b.Visit(ctx, url, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.Title, bgTaint) {
		t.Errorf("a page load in the default context read a taint seeded by a background page load: %q", plain.Title)
	}
	// payload confirmation going through the default context cannot read it either (ConfirmURL
	// inherits the caller's ctx: without the mark it is the default context)
	if _, err := b.ConfirmURL(ctx, url, "x"); err != nil {
		t.Fatal(err)
	}
	for _, c := range site.cookiesSince(n0 + 2) { // the first two are the background page loads' own requests
		if strings.Contains(c, bgTaint) {
			t.Errorf("the server saw a background page load's cookie in a request from the default context: %q", c)
		}
	}

	// Release: the context is destroyed and no new one may be created afterwards
	b.ReleaseBackgroundContext()
	if b.pool.cur.hasBackgroundContext() {
		t.Error("it should no longer hold a context after the release")
	}
	if _, err := b.Visit(bg, url, ""); !IsNoBackgroundContext(err) {
		t.Errorf("a background page load after the release should fail and be recognisable: %v", err)
	}
	// the default context is unaffected
	if _, err := b.Visit(ctx, url, ""); err != nil {
		t.Errorf("a default page load after the release should work as usual: %v", err)
	}
}
