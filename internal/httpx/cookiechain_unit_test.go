package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// However many cookies a malicious or runaway server sets, what one chain takes in is bounded:
// an over-large cookie is dropped outright, the count shares one cap across the whole chain, and the later request headers do not swell along with it.
// This is the iron rule of "no unbounded growth allowed" applied to the newly added cookie jar.
func TestChainCookiesAreBounded(t *testing.T) {
	t.Run("one response sets 200 plus one over-large", func(t *testing.T) {
		var atNext strBox
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/start":
				// the over-large one goes first: it is dropped and must not take up a slot
				http.SetCookie(w, &http.Cookie{Name: "big", Value: strings.Repeat("x", maxChainCookieBytes+1), Path: "/"})
				for i := 0; i < 200; i++ {
					http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("c%d", i), Value: "v", Path: "/"})
				}
				http.Redirect(w, r, "/next", http.StatusFound)
			case "/next":
				atNext.set(r.Header.Get("Cookie"))
			}
		}))
		defer srv.Close()

		c := newTestClient(t, srv.URL+"/", nil)
		if _, err := c.Do(t.Context(), getReq(srv.URL+"/start")); err != nil {
			t.Fatal(err)
		}
		got := atNext.get()
		if n := len(cookieItems(got)); n != maxChainCookies {
			t.Errorf("should take in exactly %d, got %d", maxChainCookies, n)
		}
		if strings.Contains(got, "big=") {
			t.Error("a cookie over the per-cookie cap should not be taken in")
		}
		if len(got) > maxChainCookies*(maxChainCookieBytes+16) {
			t.Errorf("Cookie header length %d is beyond the upper bound it should have", len(got))
		}
	})

	t.Run("several hops together still have only one cap", func(t *testing.T) {
		var atEnd strBox
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			set := func(prefix string) {
				for i := 0; i < 30; i++ {
					http.SetCookie(w, &http.Cookie{Name: fmt.Sprintf("%s%d", prefix, i), Value: "v", Path: "/"})
				}
			}
			switch r.URL.Path {
			case "/h1":
				set("a")
				http.Redirect(w, r, "/h2", http.StatusFound)
			case "/h2":
				set("b")
				http.Redirect(w, r, "/h3", http.StatusFound)
			case "/h3":
				atEnd.set(r.Header.Get("Cookie"))
			}
		}))
		defer srv.Close()

		c := newTestClient(t, srv.URL+"/", nil)
		req := &model.Request{Method: http.MethodGet, URL: srv.URL + "/h1"}
		if _, err := c.Do(t.Context(), req); err != nil {
			t.Fatal(err)
		}
		if n := len(cookieItems(atEnd.get())); n != maxChainCookies {
			t.Errorf("two hops set 60 in total, the whole chain should take in only %d, got %d", maxChainCookies, n)
		}
	})
}
