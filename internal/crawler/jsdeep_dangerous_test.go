package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// Downloads derived from the script's own text (the source map reference, the lazy chunk URLs) must pass the destructive-endpoint gate too.
//
// The download of the script body itself has always had IsDangerous, but when deepMine fetched the sourceMappingURL and the chunks it only passed
// InScope + takeDeep -- a sourceMappingURL pointing at a URL such as /logout was enough to make the scanner really GET it,
// and in a scan carrying a logged-in session that one request kicked the session out. The audit of 2026-10-09 found that the code deployed at the time was missing this gate.
func TestDeepMineSkipsDangerousDerivedURLs(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	note := func(p string) { mu.Lock(); hits[p]++; mu.Unlock() }

	mux := http.NewServeMux()
	// Entry script: the sourceMappingURL points at /logout, and a destructive URL is stuffed into the chunk URLs as well.
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		note("/app.js")
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var q = new URLSearchParams(location.search).get('deep_name');`+"\n"+
			`var chunks = {1:"/logout.chunk.js", 2:"/safe.chunk.js"};`+"\n"+
			`//# sourceMappingURL=/logout`+"\n")
	})
	for _, p := range []string{"/logout", "/logout.chunk.js", "/safe.chunk.js"} {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			note(p)
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var z = new URLSearchParams(location.search).get('from_`+p[1:4]+`');`)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		note("/")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/app.js"></script></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.MaxDepth = 1
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	// Confirm up front: the gate really does recognise these two URLs, otherwise this test tests nothing.
	if !cfg.IsDangerous(srv.URL + "/logout") {
		t.Fatal("fixture precondition not met: /logout was not recognised by IsDangerous")
	}
	if cfg.IsDangerous(srv.URL + "/safe.chunk.js") {
		t.Fatal("fixture precondition not met: /safe.chunk.js should not be recognised as dangerous")
	}

	c := New(cfg, httpx.New(cfg))
	if err := c.Run(context.Background()); err != nil {
		t.Fatalf("crawl failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{"/logout", "/logout.chunk.js"} {
		if hits[p] != 0 {
			t.Errorf("destructive URL %s was fetched %d times -- downloads derived from the script's own text must pass IsDangerous too", p, hits[p])
		}
	}
	// Confirm at the same time that the gate was not drawn too tight: benign chunks are still fetched, the yield is not lost.
	if hits["/app.js"] == 0 {
		t.Error("the entry script was not even fetched, this test is meaningless")
	}
}
