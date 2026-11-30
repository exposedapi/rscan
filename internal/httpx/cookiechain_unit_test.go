package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// 恶意或失控的服务端下发再多 cookie, 一条链上收留的也是有界的:
// 超大的 cookie 直接丢, 个数整条链共用一个上限, 后面的请求头不会跟着膨胀。
// 这是"不许有无界增长"的铁律在新增的 cookie 罐上的落实。
func TestChainCookiesAreBounded(t *testing.T) {
	t.Run("单个响应下发 200 个外加一个超大的", func(t *testing.T) {
		var atNext strBox
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/start":
				// 超大的放在最前面: 它被丢掉, 不能占用名额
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
			t.Errorf("应恰好收留 %d 个, 实际 %d 个", maxChainCookies, n)
		}
		if strings.Contains(got, "big=") {
			t.Error("超过单个上限的 cookie 不该被收留")
		}
		if len(got) > maxChainCookies*(maxChainCookieBytes+16) {
			t.Errorf("Cookie 头长度 %d 超出了应有的上界", len(got))
		}
	})

	t.Run("多跳合计也只有一个上限", func(t *testing.T) {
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
			t.Errorf("两跳共下发 60 个, 整条链应只收留 %d 个, 实际 %d 个", maxChainCookies, n)
		}
	})
}
