package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// The parameter names deep-mining digs out must really be handed over to the caller.
//
// Half of the value of deep-mining (lazy chunks and source maps) is in URLs and endpoints, the
// other half is in parameter names: the chunks and the recovered sources spell out the parameters
// the application reads itself. After deep-mining was changed to "each source produces its own
// sorted list and they are merged into one by rank at the end", somebody emptied out.Params and
// the whole test suite still went green -- not a single case checked whether these names reached
// the caller.

// deepParamSPA brings up an entry script with a source map and chunks, and returns the entry
// script's URL and body.
//
//	entry app.js:  parameter entry_param, declares a source map, references two chunks
//	app.js.map:    map_param is in the source
//	c1.js:         parameters chunk1_param and chunk1_other, carries a source map of its own
//	c1.js.map:     chunk1_map_param is in the source
//	c2.js:         parameter chunk2_param
func deepParamSPA(t *testing.T) (srv *httptest.Server, entryURL, entryBody string) {
	t.Helper()
	entryBody = `var s=location.search;import("./c1.js");import("./c2.js");x='/a?entry_param=1';` +
		"\n//# sourceMappingURL=app.js.map"
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, entryBody)
	})
	mux.HandleFunc("/static/c1.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `var s=location.search;y='/b?chunk1_param=1&chunk1_other=2';`+"\n//# sourceMappingURL=c1.js.map")
	})
	mux.HandleFunc("/static/c2.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `var s=location.search;y='/b?chunk2_param=1';`)
	})
	mux.HandleFunc("/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var s=location.search;var q='/x/y?map_param=1';"]}`)
	})
	mux.HandleFunc("/static/c1.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["c1.js"],"sourcesContent":["var s=location.search;var q='/z?chunk1_map_param=1';"]}`)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, srv.URL + "/static/app.js", entryBody
}

func newParamsCrawler(t *testing.T, target string) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{target}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("config compile failed: %v", err)
	}
	return New(cfg, httpx.New(cfg))
}

var deepParamWant = []string{"chunk1_map_param", "chunk1_other", "chunk1_param", "chunk2_param", "map_param"}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// deepMine returns the parameter names from the chunks, from the source map, and from the chunks'
// own source maps directly.
func TestDeepMineReturnsChunkAndSourceMapParamNames(t *testing.T) {
	srv, entry, body := deepParamSPA(t)
	c := newParamsCrawler(t, srv.URL+"/")
	got := c.deepMine(context.Background(), entry, body, 0)

	if g := sortedCopy(got.Params); strings.Join(g, ",") != strings.Join(deepParamWant, ",") {
		t.Errorf("the deep-mined parameter names are wrong:\n  want %v\n  got  %v", deepParamWant, g)
	}
	// the requests really were sent: one source map, two chunks and a chunk's own source map, 4 slots in all
	if used, over, _, _ := c.DeepBudget(); used != 4 || over != 0 {
		t.Errorf("4 should be admitted (app.js.map, c1, c2, c1.js.map), got used=%d over=%d", used, over)
	}
}

// mineScripts hands over the parameter names of the entry script itself, of the source map and of
// the chunks together, with the entry script's first.
func TestMineScriptsReturnsChunkAndSourceMapParamNames(t *testing.T) {
	srv, entry, _ := deepParamSPA(t)
	c := newParamsCrawler(t, srv.URL+"/")
	base, _ := url.Parse(srv.URL + "/")
	got := c.mineScripts(context.Background(), base, ScriptRefs{External: []string{entry}}).Params

	want := sortedCopy(append([]string{"entry_param"}, deepParamWant...))
	if g := sortedCopy(got); strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("the parameter names from mineScripts are wrong:\n  want %v\n  got  %v", want, g)
	}
	if len(got) == 0 || got[0] != "entry_param" {
		t.Errorf("the entry script's own name should come first, got %v", got)
	}
}
