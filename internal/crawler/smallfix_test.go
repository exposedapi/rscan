package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// fragRenderer returns one fixed set of rendered links for any page.
type fragRenderer struct{ links []string }

func (r fragRenderer) Render(_ context.Context, _ string) (RenderResult, error) {
	return RenderResult{Links: r.links}, nil
}

// hitServer records how many times the server received each path.
func hitServer(t *testing.T, body func(path string) string) (*httptest.Server, func() map[string]int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, body(r.URL.Path))
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		m := map[string]int{}
		for k, v := range hits {
			m[k] = v
		}
		return m
	}
}

func runWith(t *testing.T, srv *httptest.Server, r Renderer) {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 3
	cfg.RateLimit = 0
	cfg.Concurrency = 1
	c := New(cfg, nil)
	c.Renderer = r
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	c.cli = httpx.New(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// The /p, /p#content and /p# returned by the renderer are one and the same GET to the server, so
// it should only be fetched once; front-end routing style fragments such as #/route/a and
// #/route/b are still kept as they are (the path the server sees is the same, yet in the crawl
// queue they are still URLs distinct from one another, identical to before the change).
func TestRenderedAnchorFragmentsFetchedOnce(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	b := srv.URL
	runWith(t, srv, fragRenderer{links: []string{b + "/p", b + "/p#content", b + "/p#"}})
	if n := hits()["/p"]; n != 1 {
		t.Errorf("/p was fetched %d times, the anchor forms should fold into one page and be fetched only once", n)
	}
}

func TestDropPlainFragment(t *testing.T) {
	for in, want := range map[string]string{
		"http://h/p":          "http://h/p",
		"http://h/p#":         "http://h/p",
		"http://h/p#content":  "http://h/p",
		"http://h/p?a=1#x":    "http://h/p?a=1",
		"http://h/p#/route/a": "http://h/p#/route/a",
		"http://h/p#!/x":      "http://h/p#!/x",
		"http://h/p#?q=1":     "http://h/p#?q=1",
		"http://h/p?a=1#/r/b": "http://h/p?a=1#/r/b",
	} {
		if got := dropPlainFragment(in); got != want {
			t.Errorf("dropPlainFragment(%q) = %q, want %q", in, got, want)
		}
	}
}

// control: route-style fragments are kept, and the different plain paths among the rendered links
// are fetched as usual.
func TestRenderedRouteFragmentsKeptAndOtherLinksFetched(t *testing.T) {
	srv, hits := hitServer(t, func(string) string { return "<html><body>x</body></html>" })
	b := srv.URL
	runWith(t, srv, fragRenderer{links: []string{b + "/q#/route/a", b + "/q#/route/b", b + "/other#top"}})
	h := hits()
	if h["/other"] != 1 {
		t.Errorf("/other should be fetched once, got %d", h["/other"])
	}
	if h["/q"] < 1 {
		t.Errorf("/q should be fetched at least once, got %d", h["/q"])
	}
}

// .NET style handlers without an extension: the six camelCase names are each a distinct endpoint
// and all of them should be fetched (from the 4th on they used to be folded into {tok}).
func TestCamelCaseHandlersAllFetched(t *testing.T) {
	names := []string{"ForgotPasswordConfirmation", "ResetPasswordConfirmation", "ConfirmEmailAddress",
		"ManageAccountSettings", "RegisterNewCustomer", "ChangePasswordSuccess"}
	srv, hits := hitServer(t, func(p string) string {
		if p == "/" {
			var b strings.Builder
			b.WriteString("<html><body>")
			for _, n := range names {
				fmt.Fprintf(&b, `<a href="/app/%s">x</a>`, n)
			}
			return b.String() + "</body></html>"
		}
		return "<html><body>leaf</body></html>"
	})
	runWith(t, srv, nil)
	h := hits()
	for _, n := range names {
		if h["/app/"+n] != 1 {
			t.Errorf("/app/%s should be fetched once, got %d", n, h["/app/"+n])
		}
	}
}

func TestIsCamelWords(t *testing.T) {
	for s, want := range map[string]bool{
		"ForgotPasswordConfirmation": true, "ResetPassword": true, "AbcDef": true,
		"Abc": false, "abcDef": false, "ForgotPassword2": false, "Ab1Cde": false,
		"AbDef": false, "ABCdef": false, "": false, "Forgot_Password": false,
	} {
		if got := isCamelWords(s); got != want {
			t.Errorf("isCamelWords(%q) = %v, want %v", s, got, want)
		}
	}
	// A camelCase name containing a digit is still folded as a random token.
	if !looksRandom("ForgotPassword2Confirmation") {
		t.Error("a camelCase name containing a digit should still be folded")
	}
}

// Guard: a batch of random-looking IDs (base62, mixed digits, hexadecimal, mixed case) all still
// fold into {tok}/{hash}.
func TestRandomIDsStillFolded(t *testing.T) {
	ids := []string{}
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	seed := uint32(12345)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed >> 8 }
	for i := 0; i < 100; i++ {
		n := 10 + int(next()%20)
		b := make([]byte, n)
		for k := range b {
			b[k] = alpha[int(next())%len(alpha)]
		}
		b[0] = 'A' + byte(next()%26) // guarantee an uppercase letter
		b[1] = 'a' + byte(next()%26)
		b[2] = '0' + byte(next()%10) // guarantee a digit
		ids = append(ids, string(b))
	}
	for _, s := range ids {
		got := digitsToPlaceholder("/c/" + s)
		if got != "/c/{tok}" && got != "/c/{hash}" {
			t.Errorf("random-looking ID %q was let through as %q", s, got)
		}
	}
}
