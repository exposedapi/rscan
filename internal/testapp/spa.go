package testapp

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
)

// SPACases are the entry URLs involved in the single-page-application reconnaissance cases.
//
// All three paths deliberately appear in no HTML link at all; each can only be found through
// the front-end routing table, a lazy chunk, or source map recovery respectively.
// Whichever of them the scanner fails to report shows that the matching mining chain is broken.
var SPACases = []string{
	"/spa/profile/1", // written only in the front-end routing table
	"/spa/hidden",    // written only in the lazy chunk
	"/spa/frommap",   // written only in the original source inside the source map
}

// SPAEntry is the only link hooked up on the home page.
const SPAEntry = "/spa/"

// registerSPA hooks up a set of endpoints that simulate a single-page application.
func registerSPA(mux *http.ServeMux) {
	// entry page: nothing at all but one script, just like a real single-page application.
	mux.HandleFunc(SPAEntry, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != SPAEntry {
			http.NotFound(w, r)
			return
		}
		writeHTML(w, page("single-page application", `<div id=app></div><script src="/spa/static/app.js"></script>`))
	})

	// entry script: carries the routing table, one chunk reference and one source map declaration.
	mux.HandleFunc("/spa/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var routes=[`+
			`{path:"/spa/profile/:id",component:P},`+
			`{path:"/spa/settings",component:S},`+
			`{path:"/spa/*",component:NF}];`+
			`function load(n){return import("chunk-lazy.js")}`+"\n"+
			`//# sourceMappingURL=app.js.map`)
	})

	// lazy chunk: the home page never loads it, and it holds another entry and that entry's parameter.
	mux.HandleFunc("/spa/static/chunk-lazy.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var routes=[{path:"/spa/hidden"}];`+
			`function q(){return fetch("/spa/hidden?q=" + encodeURIComponent(v))}`)
	})

	// source map: sourcesContent holds the original source from before bundling.
	mux.HandleFunc("/spa/static/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		sm := map[string]any{
			"version": 3,
			"sources": []string{"webpack:///src/views/FromMap.vue"},
			"sourcesContent": []string{
				"export default {\n" +
					"  // after bundling and minifying these names will all be rewritten, only in the original source are they recognisable\n" +
					"  mounted() {\n" +
					"    const keyword = new URLSearchParams(location.search).get('kw')\n" +
					"    fetch('/spa/frommap?kw=' + keyword)\n" +
					"  },\n" +
					"  routes: [{ path: '/spa/frommap' }]\n" +
					"}\n",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sm)
	})

	// ---- the real reflection points each of the three chains above leads to ----

	// path segment reflection, only testable once /spa/profile/:id has first been found in the routing table.
	mux.HandleFunc("/spa/profile/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/spa/profile/")
		writeHTML(w, page("profile page", "<div>user "+id+"</div>"))
	})

	// query parameter reflection, only once the lazy chunk has first been mined is this entry and this parameter known.
	mux.HandleFunc("/spa/hidden", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("hidden page", "<div>search "+r.URL.Query().Get("q")+"</div>"))
	})

	// query parameter reflection, only by recovering the source map is the name kw obtained.
	mux.HandleFunc("/spa/frommap", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("from the source map", "<div>keyword "+r.URL.Query().Get("kw")+"</div>"))
	})

	// the correctly encoded control group.
	mux.HandleFunc("/spa/settings", func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("settings", "<div>tab "+html.EscapeString(r.URL.Query().Get("tab"))+"</div>"))
	})
}
