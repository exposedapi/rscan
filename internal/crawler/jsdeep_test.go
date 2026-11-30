package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func TestSourceMapURL(t *testing.T) {
	cases := []struct {
		name string
		js   string
		want string
	}{
		{"current form", "var a=1;\n//# sourceMappingURL=app.js.map", "app.js.map"},
		{"old form", "var a=1;\n//@ sourceMappingURL=app.js.map", "app.js.map"},
		{"block comment form", "var a=1;\n/*# sourceMappingURL=/static/a.map */", "/static/a.map"},
		{"an inline one needs no further request", "var a=1;\n//# sourceMappingURL=data:application/json;base64,eyJ2IjozfQ==", ""},
		{"no declaration", "var a=1;", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := SourceMapURL(c.js); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// By the spec the declaration is written at the end of the file. Scanning only the tail is both for speed and so as
// not to run into a string constant in the code that happens to contain this wording.
func TestSourceMapURLOnlyLooksAtTail(t *testing.T) {
	js := `var s="//# sourceMappingURL=fake.map";` + strings.Repeat("x", 9000)
	if got := SourceMapURL(js); got != "" {
		t.Errorf("a fake declaration in the body should not be adopted, got %q", got)
	}
	if got := SourceMapURL(js + "\n//# sourceMappingURL=real.map"); got != "real.map" {
		t.Errorf("the real declaration at the tail should be adopted, got %q", got)
	}
}

func TestMineSourceMapReturnsOriginalSource(t *testing.T) {
	raw := []byte(`{"version":3,
		"sources":["webpack:///src/views/A.vue","webpack:///src/views/B.vue"],
		"sourcesContent":["const q = new URLSearchParams(location.search); const keyword = q.get('kw')","","const tab = q.get('tab')"]}`)
	sources, content := MineSourceMap(raw)
	if len(sources) != 2 {
		t.Fatalf("got %d source file paths", len(sources))
	}
	if !strings.Contains(content, "'kw'") || !strings.Contains(content, "'tab'") {
		t.Errorf("the original source code is incomplete: %q", content)
	}
	// The files have to be kept apart, otherwise the end of the previous one and the start of the next one stick together into a fake string
	if strings.Contains(content, "get('kw')const") {
		t.Error("no separator between adjacent files")
	}
	// Running the existing mining logic over it should read out the parameter names -- that is the whole point of restoring the source map.
	// Note that the original text has to bear traces of "reading the URL" before MineParamNames's threshold lets it through;
	// this is also exactly why mining the minified artifact is not clean and restoring the original text is what works.
	names := MineParamNames(content)
	found := map[string]bool{}
	for _, n := range names {
		found[n] = true
	}
	if !found["kw"] {
		t.Errorf("the parameter name kw in the original source code was not mined out, got %v", names)
	}
}

func TestMineSourceMapRejectsGarbage(t *testing.T) {
	for _, raw := range []string{"", "not json", "{", "[1,2,3]"} {
		if _, content := MineSourceMap([]byte(raw)); content != "" {
			t.Errorf("%q is not a source map, it should not return content", raw)
		}
	}
}

func TestMineRoutesCoversThreeRouters(t *testing.T) {
	js := `var r=[{path:"/vue/list",component:A},{path:'/vue/item/:id'}];` +
		`const ng=[{path:"/ng/users/:uid",component:U}];` +
		`<Route path="/react/admin" element={<A/>} />`
	got := MineRoutes(js)
	set := map[string]bool{}
	for _, p := range got {
		set[p] = true
	}
	for _, want := range []string{"/vue/list", "/vue/item/1", "/ng/users/1", "/react/admin"} {
		if !set[want] {
			t.Errorf("missing route %s, got %v", want, got)
		}
	}
}

// Placeholder segments have to be filled with concrete values to be requestable; wildcards and static assets have no corresponding real page.
func TestNormalizeRoute(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/user/:id", "/user/1"},
		{"/user/:id/post/:pid", "/user/1/post/1"},
		{"/blog/:slug?", "/blog/1"},
		{"/", ""},
		{"", ""},
		{"relative/path", ""},  // not an absolute path, no target can be resolved from it
		{"/files/app.js", ""},  // a static asset is not a page
		{"/a/(b|c)", ""},       // a regex route has no definite target
		{"/a/[id]", ""},        // the placeholder syntax of file-based routing
		{"/shop/*", "/shop/1"}, // a wildcard tail segment is filled with a concrete value
	}
	for _, c := range cases {
		if got := normalizeRoute(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

// A chunk's relative path has to be resolved against the directory the script itself sits in, not against the page URL.
//
// The "js/chunk-abc.js" written in the bundle means the directory next to the script;
// resolving against the page URL would work out to under the site root, and none of them would be fetched.
func TestMineChunkURLsResolvesAgainstScriptDir(t *testing.T) {
	script, _ := url.Parse("https://x.com/static/js/app.1a2b.js")
	js := `import("chunk-lazy.js");t.src="js/vendor.js";u="/abs/other.js"`
	got := MineChunkURLs(js, script)
	set := map[string]bool{}
	for _, u := range got {
		set[u] = true
	}
	for _, want := range []string{
		"https://x.com/static/js/chunk-lazy.js",
		"https://x.com/static/js/js/vendor.js",
		"https://x.com/abs/other.js",
	} {
		if !set[want] {
			t.Errorf("missing chunk %s, got %v", want, got)
		}
	}
}

func TestMineChunkURLsSkipsSelf(t *testing.T) {
	script, _ := url.Parse("https://x.com/static/app.js")
	got := MineChunkURLs(`var self="app.js";import("other.js")`, script)
	for _, u := range got {
		if u == script.String() {
			t.Error("a self-reference should not be taken for a chunk")
		}
	}
	if len(got) != 1 || got[0] != "https://x.com/static/other.js" {
		t.Errorf("should mine only other.js, got %v", got)
	}
}

func TestMineChunkURLsNeedsScriptURL(t *testing.T) {
	if got := MineChunkURLs(`import("a.js")`, nil); got != nil {
		t.Errorf("without a script URL a relative path cannot be resolved, it should return empty, got %v", got)
	}
}
