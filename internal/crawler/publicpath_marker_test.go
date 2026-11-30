package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// The condition for trusting publicPath: the ".p=" assignment only counts when
// it sits right beside a webpack runtime marker.
//
// For a while, as soon as the word "webpack" appeared in the file, any x.p="/"
// was taken for the root of the chunks.
// A build whose publicPath is "auto" has no such literal, and chunk names are
// relative to the directory the script sits in; in that case one unrelated
// lib.p="/" in the file mis-resolves "js/chunk-7.js" from
// /assets/js/chunk-7.js into /js/chunk-7.js
// -- which used to resolve correctly (publicPath not trusted), while the wrong
// URL inevitably 404s and wastes a deep-mining slot as well.

func chunkResolved(t *testing.T, js, script string) map[string]bool {
	t.Helper()
	return mineChunkSet(t, js, script)
}

func wantOnly(t *testing.T, label string, got map[string]bool, want string) {
	t.Helper()
	if !got[want] || len(got) != 1 {
		t.Errorf("%s: want only %s, got %v", label, want, got)
	}
}

// Reproduction: the file merely mentions webpack and .p="/" is an unrelated
// assignment -> still resolved against the directory the script sits in.
func TestChunkURLsUnrelatedPublicPathAssignmentIgnoredEvenIfWebpackMentioned(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	const want = "https://ex.com/assets/js/chunk-7.js"

	for name, js := range map[string]string{
		"webpack mentioned in a comment":              `/*webpack*/var lib={};lib.p="/";load("js/chunk-7.js")`,
		"webpack mentioned in a string":               `var help="see the webpack docs";lib.p="/";load("js/chunk-7.js")`,
		"another spelling of the webpack public path": `var a="__webpack_public_path__";lib.p="/";load("js/chunk-7.js")`,
		"marker appears far away from .p= (100KB)":    `lib.p="/";load("js/chunk-7.js");` + strings.Repeat(" ", 100000) + `self.webpackChunkfoo=[]`,
		"marker appears far before .p= (100KB)":       `self.webpackJsonp=[];` + strings.Repeat(" ", 100000) + `lib.p="/";load("js/chunk-7.js")`,
	} {
		wantOnly(t, name, chunkResolved(t, js, script), want)
	}
}

// Control cases: several forms of a real runtime, where publicPath is trusted as
// before (for the real Next.js runtime see
// TestChunkURLsNextRuntimeResolvesAgainstPublicPath, for a whole Vite main
// bundle see another one).
func TestChunkURLsPublicPathNearRealRuntimeMarkersStillTrusted(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	for name, c := range map[string]struct{ js, want string }{
		// unminified: __webpack_require__.p carries the marker itself
		"unminified webpack": {
			`__webpack_require__.p = "/dist/";__webpack_require__.u = function(e){return "js/chunk-7.js"}`,
			"https://ex.com/dist/js/chunk-7.js",
		},
		// webpack 4 minified: a few hundred bytes after o.p="/static/" comes window.webpackJsonp
		"webpack 4 minified": {
			`!function(e){function r(){}var n={};r.m=e,r.c=n,r.d=function(){},r.p="/static/",r.oe=function(e){throw e};` +
				`var i=window.webpackJsonp=window.webpackJsonp||[];load("js/chunk-7.js")`,
			"https://ex.com/static/js/chunk-7.js",
		},
		// webpack 5 minified: f.p="/_next/" comes first, self.webpackChunk_N_E after (about 0.7KB apart in a real runtime)
		"webpack 5 minified": {
			`f.p="/_next/",(()=>{var e={}})(),c=self.webpackChunk_N_E=self.webpackChunk_N_E||[];load("static/chunks/x-1.js")`,
			"https://ex.com/_next/static/chunks/x-1.js",
		},
		// a webpack 5 build with a custom global name: no webpackChunk, but the script loader has data-webpack
		"custom global name": {
			`r.getAttribute("data-webpack")==a+d;f.p="/cdn/";f.g=self.myAppJsonp=[];load("js/chunk-7.js")`,
			"https://ex.com/cdn/js/chunk-7.js",
		},
		// the marker comes before .p= (the runtime opens with the webpackJsonp declaration)
		"marker first": {
			`var t=window.webpackJsonp=[];n.p="/static/";load("js/chunk-7.js")`,
			"https://ex.com/static/js/chunk-7.js",
		},
	} {
		wantOnly(t, name, chunkResolved(t, c.js, script), c.want)
	}
}

// The distance boundary: the behaviour differs on either side of the marker
// landing exactly inside the window (one byte further and it is outside).
func TestChunkURLsPublicPathMarkerWindowBoundary(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	const marker = "webpackChunk" // exactly the string searched for in webpackRuntimeMarkers
	head := `f.p="/root/";`       // ".p=" is at byte 1
	build := func(gap int) string {
		return head + strings.Repeat(" ", gap) + marker + `x;load("js/chunk-7.js")`
	}
	// the window is webpackMarkerWindow bytes on each side of ".p="; the marker must fall entirely within pos+window
	inside := webpackMarkerWindow - len(head) - len(marker) + 1
	wantOnly(t, "marker just inside the window", chunkResolved(t, build(inside), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "marker just outside the window", chunkResolved(t, build(inside+1), script), "https://ex.com/assets/js/chunk-7.js")
}

// The first .p= is unrelated and only the second sits right beside the runtime:
// only the latter is trusted.
func TestWebpackPublicPathSkipsAssignmentsAwayFromRuntime(t *testing.T) {
	js := `lib.p="/unrelated/";` + strings.Repeat(" ", 100000) +
		`f.p="/real/";var i=window.webpackJsonp=[]`
	u, _ := url.Parse("https://ex.com/assets/app.js")
	got := webpackPublicPath(js, u)
	if got == nil || got.String() != "https://ex.com/real/" {
		t.Errorf("should take the /real/ that sits right beside the runtime marker, got %v", got)
	}
}

// The window size is pinned with literals (it does not follow
// webpackMarkerWindow, otherwise changing the constant to 1<<30 would still be
// all green): in a real runtime only a fraction of a KB separates .p= from the
// marker, and widening it to 6KB must still be accepted (minified modules such
// as the css loader get wedged in between); 100KB apart is not the same stretch
// of runtime.
func TestChunkURLsPublicPathMarkerDistanceLiterals(t *testing.T) {
	const script = "https://ex.com/assets/app.js"
	build := func(gap int) string {
		return `f.p="/root/";` + strings.Repeat(" ", gap) + `self.webpackChunkx=[];load("js/chunk-7.js")`
	}
	wantOnly(t, "700 bytes apart (the order of magnitude of a real Next.js runtime)", chunkResolved(t, build(700), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "6000 bytes apart", chunkResolved(t, build(6000), script), "https://ex.com/root/js/chunk-7.js")
	wantOnly(t, "100000 bytes apart", chunkResolved(t, build(100000), script), "https://ex.com/assets/js/chunk-7.js")
}
