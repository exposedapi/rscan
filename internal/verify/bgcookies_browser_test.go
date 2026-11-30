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

// Real-browser test (skipped in short mode, run only in a separate locked run): a background page
// load is opened in a separate context, but the cookies crawl rendering (the default context) piled
// up are copied in one way and incrementally, and not in the reverse direction; what the observer
// gets is the cookie names visible to this address in the background context.

type cookieSite struct {
	srv *httptest.Server
	mu  sync.Mutex
	hdr []string
}

func newCookieSite(t *testing.T) *cookieSite {
	t.Helper()
	s := &cookieSite{}
	mux := http.NewServeMux()
	set := func(name, cookie string) {
		mux.HandleFunc(name, func(w http.ResponseWriter, r *http.Request) {
			for _, c := range strings.Split(cookie, "|") {
				w.Header().Add("Set-Cookie", c)
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>set</body></html>")
		})
	}
	set("/set", "sid=1; Path=/|hid=h1; Path=/; HttpOnly")
	set("/setlate", "late=1; Path=/")
	set("/setbg", "bgonly=1; Path=/")
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hdr = append(s.hdr, r.Header.Get("Cookie"))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>t</title></head><body><script>document.title = "ck=" + document.cookie;</script></body></html>`)
	})
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *cookieSite) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hdr) == 0 {
		return ""
	}
	return s.hdr[len(s.hdr)-1]
}

func TestBackgroundVisitGetsCrawlCookiesOneWay(t *testing.T) {
	if testing.Short() {
		t.Skip("needs to start Chrome, skipping in short mode")
	}
	b, _, _ := newBrowser(t)
	site := newCookieSite(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bg := WithBackground(ctx)
	page := site.srv.URL + "/page"

	// crawl rendering (the default context) seeds a cookie
	if _, err := b.Visit(ctx, site.srv.URL+"/set", ""); err != nil {
		t.Fatal(err)
	}

	// The background page load: it carries sid and the HttpOnly hid; the observer reported them
	obs := NewBGObserver()
	res, err := b.Visit(WithBGObserver(bg, obs), page, "")
	if err != nil {
		t.Fatalf("the background page load failed: %v", err)
	}
	if !strings.Contains(res.Title, "sid=1") || strings.Contains(res.Title, "hid") {
		t.Errorf("the page script should see sid and not the HttpOnly hid: %q", res.Title)
	}
	if h := site.last(); !strings.Contains(h, "sid=1") || !strings.Contains(h, "hid=h1") {
		t.Errorf("the server should see both cookies in the background page load's request: %q", h)
	}
	names, ok := obs.Cookies()
	if !ok || !containsStr(names, "sid") || !containsStr(names, "hid") {
		t.Errorf("the observer should get sid / hid: %v %v", names, ok)
	}

	// afterwards late is added to the default context: the next background page load past the throttle interval carries it
	if _, err := b.Visit(ctx, site.srv.URL+"/setlate", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(cookieSyncEvery + 300*time.Millisecond)
	obs2 := NewBGObserver()
	if _, err := b.Visit(WithBGObserver(bg, obs2), page, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := obs2.Cookies(); !containsStr(n, "late") {
		t.Errorf("a newly added cookie should be synced in: %v", n)
	}
	if !strings.Contains(site.last(), "late=1") {
		t.Errorf("the server should see late: %q", site.last())
	}

	// Nothing is copied in the reverse direction: a cookie a background page load got itself never
	// appears in the default context
	if _, err := b.Visit(bg, site.srv.URL+"/setbg", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Visit(ctx, page, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(site.last(), "bgonly") {
		t.Errorf("the default context should not see a cookie seeded by a background page load: %q", site.last())
	}
	def, err := b.DefaultCookieNames(ctx, page)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sid", "hid", "late"} {
		if !containsStr(def, want) {
			t.Errorf("the default context's cookie names should include %s: %v", want, def)
		}
	}
	if containsStr(def, "bgonly") {
		t.Errorf("the default context should not have bgonly: %v", def)
	}
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
