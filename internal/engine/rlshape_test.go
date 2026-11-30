package engine

// A rate-limit fixture modelled on a certain logistics site (RL1L): the first 200 requests are all
// normal, then a long stretch (up to the 700th) is all 429, after which it recovers.
// The site is synthetic (one home page, 40 sections, 400 detail pages with a query parameter, and a
// few pages that really are vulnerable), and the request volume is large enough for the 429 window
// to fall across both the crawl stage and the reconnaissance stage.
//
// It uses only the APIs that already exist in the baseline tree, so this file can also be run in
// base_v10a and the numbers from both sides compared side by side: the request counts must be
// equal, the page count and the number of junk pages fetched must be equal, and the only thing that
// changes is the bookkeeping of "no reflection" and "inconclusive (rate limited)".

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// rlLalaItems is the number of detail pages. The paths differ only by letters (digits would be
// folded into one shape by the endpoint signature and only the first few would be fetched).
const rlLalaItems = 400

func rlLalaWord(prefix string, i int) string {
	return prefix + string(rune('a'+i/676%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}

// rlLalaSite returns the handler of the synthetic site: the home page links to 400 detail pages of
// mutually different shapes (/pXXX?ref=top, the parameter is not reflected) and to 4 pages that
// really are vulnerable (/vXXX?q=hello, where q is reflected verbatim in the HTML text).
func rlLalaSite() http.Handler {
	mux := http.NewServeMux()
	page := func(title, body string) string {
		return "<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" + body + "</body></html>"
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/":
			var b strings.Builder
			for i := 0; i < rlLalaItems; i++ {
				fmt.Fprintf(&b, `<a href="/%s?ref=top">item</a> `, rlLalaWord("p", i))
			}
			for i := 0; i < 4; i++ {
				fmt.Fprintf(&b, `<a href="/%s?q=hello">v</a> `, rlLalaWord("v", i))
			}
			_, _ = w.Write([]byte(page("home", b.String())))
		case strings.HasPrefix(r.URL.Path, "/v"):
			_, _ = w.Write([]byte(page("v", "<div>"+r.URL.Query().Get("q")+"</div>")))
		case strings.HasPrefix(r.URL.Path, "/p"):
			_, _ = w.Write([]byte(page("item", "<p>an item</p>")))
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

type rlLalaNumbers struct {
	Requests   int
	Pages      int
	Junk       int // pages on the books, but ones the server answered 429 to
	NoEcho     int // probes whose verdict in the progress log is "no reflection"
	Inconcl    int // probes whose verdict in the progress log is "inconclusive (rate limited)"
	Findings   int
	Limited    int // the number of requests the server actually answered 429 to
	Result     *Result
	PagesList  []string
	LimitedSet map[string]bool
}

func rlLalaRun(t *testing.T, window rlDecider, kind string) rlLalaNumbers {
	t.Helper()
	site := rlLalaSite()
	var n atomic.Int64
	var limited atomic.Int64
	limitedPaths := map[string]bool{}
	var mu = make(chan struct{}, 1)
	rec := &rlRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1))
		rec.add(rlNormalize("A", r))
		if window(i, r) {
			limited.Add(1)
			mu <- struct{}{}
			limitedPaths[r.URL.Path] = true
			<-mu
			rlWrite(w, r, kind)
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := rlRun(t, []*httptest.Server{srv}, rec, true, 1, func(c *config.Config) {
		c.MaxPages = 5000
		c.MaxRequests = 60000
	})
	out := rlLalaNumbers{Requests: int(r.Requests), Pages: len(r.Pages), Findings: len(r.Findings),
		Limited: int(limited.Load()), Result: r.Res, LimitedSet: limitedPaths}
	for _, p := range r.Res.Pages {
		if i := strings.Index(p, "://"); i >= 0 {
			if j := strings.IndexByte(p[i+3:], '/'); j >= 0 {
				path := p[i+3+j:]
				if q := strings.IndexByte(path, '?'); q >= 0 {
					path = path[:q]
				}
				if limitedPaths[path] {
					out.Junk++
				}
			}
		}
	}
	for _, res := range r.Results {
		switch {
		case res == "no reflection":
			out.NoEcho++
		case strings.HasPrefix(res, "inconclusive"):
			out.Inconcl++
		}
	}
	return out
}

// TestRateLimitSustainedShape records the numbers on the fixture modelled on that logistics site
// (with RL_SHAPE_OUT=<file> they are appended to that file instead, so the two trees can each be
// run once and compared side by side).
func TestRateLimitSustainedShape(t *testing.T) {
	kinds := []string{rlHTML, rlShort, rlJSON}
	for _, kind := range kinds {
		nb := rlLalaRun(t, rlWindow(200, 700), kind)
		line := fmt.Sprintf("kind=%s requests=%d pages=%d junk_pages=%d limited_responses=%d probes_no_echo=%d probes_inconclusive=%d findings=%d",
			kind, nb.Requests, nb.Pages, nb.Junk, nb.Limited, nb.NoEcho, nb.Inconcl, nb.Findings)
		t.Log(line)
		if path := os.Getenv("RL_SHAPE_OUT"); path != "" {
			f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString(line + "\n")
			_ = f.Close()
		}
	}
}
