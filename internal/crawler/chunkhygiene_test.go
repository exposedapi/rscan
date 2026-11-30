package crawler

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hygiene cases for chunk mining: the deep-mining budget is charged by "the number of requests sent", so a
// fake URL that is certain to 404 and a real chunk spend the same slot. What is pinned here is "do not
// spend slots on fake URLs", while at the same time making sure not a single real chunk is missing.

func readCrawlerTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("the sample %s could not be read: %v", name, err)
	}
	return string(b)
}

func mineChunkSet(t *testing.T, js, script string) map[string]bool {
	t.Helper()
	u, err := url.Parse(script)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, c := range MineChunkURLs(js, u) {
		set[c] = true
	}
	return set
}

// A real Next.js runtime (testdata/next_runtime.js, taken from a live site).
//
// It writes literals such as "static/chunks/2974-xxxx.js" into f.u, and they are relative to f.p="/_next/"
// (publicPath), not to the directory the runtime script itself sits in. Resolving against the script
// directory, as it used to, gives /_next/static/chunks/static/chunks/2974-xxxx.js -- the directory is
// stacked one level deeper, all four chunks 404, and four deep-mining slots are taken up for nothing.
func TestChunkURLsNextRuntimeResolvesAgainstPublicPath(t *testing.T) {
	js := readCrawlerTestdata(t, "next_runtime.js")
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/webpack-ce617353cdbb9374.js")

	for _, want := range []string{
		"https://ex.com/_next/static/chunks/2974-099a812561290590.js",
		"https://ex.com/_next/static/chunks/8891-0f496facdda0386c.js",
		"https://ex.com/_next/static/chunks/2768-2574fa2a516d7f08.js",
		"https://ex.com/_next/static/chunks/5846-2fef0fa7aeca77cb.js",
	} {
		if !got[want] {
			t.Errorf("the real chunk %s was not mined out, got %v", want, got)
		}
	}
	for u := range got {
		if strings.Contains(u, "/static/chunks/static/chunks/") {
			t.Errorf("a fake URL with a stacked directory appeared: %s", u)
		}
	}
	if len(got) != 4 {
		t.Errorf("this runtime has only 4 chunk names fully written out, got %d: %v", len(got), got)
	}
}

// publicPath is only believed when it "really is a webpack runtime": an ordinary script that happens to
// have an x.p="/" assignment must not have it taken as the root of the chunks. With no trace of webpack it
// is still resolved against the directory the script sits in (the original behaviour).
func TestChunkURLsIgnoresPublicPathOutsideWebpack(t *testing.T) {
	js := `var s={};s.p="/other/";load("static/chunks/a-1.js")`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/x.js")
	want := "https://ex.com/_next/static/chunks/static/chunks/a-1.js"
	if !got[want] || len(got) != 1 {
		t.Errorf("with no trace of webpack it should keep resolving against the script directory, want %s, got %v", want, got)
	}
}

// publicPath must be in absolute form and end in /. webpack concatenates it with the file name directly, so
// without the trailing slash the concatenation produces a different name; a relative form, in turn, is
// relative to the page and not to the script, which cannot be determined here, so it is better to fall back
// to the original behaviour.
func TestChunkURLsRejectsUnusablePublicPath(t *testing.T) {
	for _, pp := range []string{`"/_next"`, `"_next/"`, `""`, `"static/"`} {
		js := `/*webpackChunk*/ f.p=` + pp + `;f.u=e=>"static/chunks/"+e+".js";load("static/chunks/a-1.js")`
		got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/x.js")
		want := "https://ex.com/_next/static/chunks/static/chunks/a-1.js"
		if !got[want] {
			t.Errorf("publicPath=%s is unusable, it should fall back to resolving against the script directory, got %v", pp, got)
		}
	}
}

// When publicPath is written as an absolute URL (a CDN deployment) the chunks live under that URL; whether
// they are within the authorised scope is judged afterwards by the caller's InScope, and the only job here
// is to compute it correctly.
func TestChunkURLsAbsolutePublicPath(t *testing.T) {
	js := `/*webpackChunk*/ f.p="https://cdn.ex.com/app/";f.u=e=>"static/chunks/x-1.js"`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/w.js")
	if !got["https://cdn.ex.com/app/static/chunks/x-1.js"] || len(got) != 1 {
		t.Errorf("the absolute publicPath did not take effect, got %v", got)
	}
}

// Forms beginning with ./ ../ / are not relative to publicPath in the first place: ./ and ../ are relative
// to the script that references them (the Vite / rollup form), and / is the site root. Even with a
// publicPath they must not be changed.
func TestChunkURLsPublicPathDoesNotTouchExplicitRelative(t *testing.T) {
	js := `/*webpackChunk*/ f.p="/_next/";import("./a-1.js");import("../b-2.js");load("/abs/c-3.js")`
	got := mineChunkSet(t, js, "https://ex.com/_next/static/chunks/w.js")
	for _, want := range []string{
		"https://ex.com/_next/static/chunks/a-1.js",
		"https://ex.com/_next/static/b-2.js",
		"https://ex.com/abs/c-3.js",
	} {
		if !got[want] {
			t.Errorf("missing %s, got %v", want, got)
		}
	}
}

// The CRA (webpack 4) runtime concatenates the file name as "static/js/" + id + "." + hash + ".chunk.js",
// in which ".chunk.js" is a literal on its own. It is not a file name, and it used to be resolved into
// /static/js/.chunk.js.
func TestChunkURLsRejectsDotFileNames(t *testing.T) {
	cra := `function s(e){return c.p+"static/js/"+({}[e]||e)+"."+{3:"1a2b3c4d",4:"deadbeef"}[e]+".chunk.js"}`
	got := mineChunkSet(t, cra, "https://a.com/static/js/main.8f3a1c2d.js")
	if len(got) != 0 {
		t.Errorf("the CRA runtime has no complete chunk name, yet %v was mined out", got)
	}

	for _, js := range []string{
		`x=".chunk.js"`, `x="a/.js"`, `x="./.js"`, `x="../.hidden.js"`, `x="static/js/.min.js"`,
	} {
		if got := mineChunkSet(t, js, "https://a.com/static/js/m.js"); len(got) != 0 {
			t.Errorf("%s: the file name begins with a dot, it should not count as a chunk, got %v", js, got)
		}
	}
	// a directory name beginning with a dot is normal (.well-known), only the file name counts
	if got := mineChunkSet(t, `x=".well-known/app.js"`, "https://a.com/m.js"); !got["https://a.com/.well-known/app.js"] {
		t.Errorf("a directory beginning with a dot should not be killed off by mistake, got %v", got)
	}
}

// control case: the Vite / rollup literal form is unaffected.
func TestChunkURLsViteLiteralsUnchanged(t *testing.T) {
	got := mineChunkSet(t, `import("./Users-4f5a6b7c.js");import("./Orders-8d9e0a1b.js")`,
		"https://a.com/assets/index-abc123.js")
	for _, want := range []string{
		"https://a.com/assets/Users-4f5a6b7c.js",
		"https://a.com/assets/Orders-8d9e0a1b.js",
	} {
		if !got[want] || len(got) != 2 {
			t.Errorf("missing %s, got %v", want, got)
		}
	}

	// The __vite__mapDeps table at the start of a real Vite entry (taken from a live site): 15 .js chunks (plus 7 .css ones), not one may be missing.
	deps := mineChunkSet(t, readCrawlerTestdata(t, "vite_mapdeps.js"), "https://ex.com/assets/index-Bx1.js")
	if len(deps) != 15 {
		t.Errorf("the mapDeps table has 15 .js chunks, got %d: %v", len(deps), deps)
	}
	for _, name := range []string{"D9KLKe-a.js", "BwfGgbMa.js", "Cxk9vRgq.js", "_fA6U3tx.js", "Bt-_Z4XB.js"} {
		if !deps["https://ex.com/assets/"+name] {
			t.Errorf("%s from mapDeps was lost: %v", name, deps)
		}
	}
}

// A whole real Vite main bundle (872KB, skipped when the file cannot be reached): 18 candidates could be
// mined out before, and that must be preserved exactly as it was.
// Among them gtm.js / matomo.js are string constants in the code, which is existing lenient behaviour and
// is not changed here.
func TestChunkURLsRealViteBundleKeepsAllCandidates(t *testing.T) {
	dir := os.Getenv("RSCAN_REAL_DATA")
	if dir == "" {
		t.Skip("RSCAN_REAL_DATA (the real sample directory) was not given, skipping")
	}
	b, err := os.ReadFile(filepath.Join(dir, "bundle.js"))
	if err != nil {
		t.Skip(err)
	}
	got := mineChunkSet(t, string(b), "https://ex.com/assets/index-abc.js")
	if len(got) != 18 {
		t.Errorf("the real main bundle should mine out 18 candidates, got %d: %v", len(got), got)
	}
	for _, name := range []string{"D9KLKe-a.js", "CgEnuWJb.js", "gtm.js", "matomo.js"} {
		if !got["https://ex.com/assets/"+name] {
			t.Errorf("the candidate %s was lost", name)
		}
	}
}

// Several forms of publicPath assignment must all be recognised (minified and un-minified spacing, single
// and double quotes), anything that is not a property assignment is not recognised, and they go in order of
// appearance.
func TestPublicPathLiteralsForms(t *testing.T) {
	js := `a.p="/one/";__webpack_require__.p = "/two/";b.p='/three/';c.p = '/four/';` +
		`"x".p="/not-ident/";` + `d.p=/regex/;` + `e.p="has space/";` + `f.p="";` + `g.p=x+"/y/";`
	got := publicPathLiterals(js)
	want := []string{"/one/", "/two/", "/three/", "/four/"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("want %v, got %v", want, got)
	}
	if got := publicPathLiterals(`.p="/leading/"`); len(got) != 0 {
		t.Errorf("a .p= at the start of a line has no identifier in front of it and should not be recognised: %v", got)
	}
	long := strings.Repeat("a", maxPublicPathLen+1)
	if got := publicPathLiterals(`x.p="/` + long + `/"`); len(got) != 0 {
		t.Errorf("an over-long one is not a path: %v", got)
	}
}

// The number of candidates has an upper bound: even a bundle stuffed full of .p= assignments is not scanned
// without limit.
func TestPublicPathLiteralsBounded(t *testing.T) {
	js := strings.Repeat(`x.p="/a/";`, 100)
	if got := publicPathLiterals(js); len(got) != maxPublicPathCandidates {
		t.Errorf("candidates should have the upper bound %d, got %d", maxPublicPathCandidates, len(got))
	}
}

// The first usable publicPath takes effect; an unusable one (relative form, missing trailing slash) is
// skipped and the next one is looked at.
// (the marker used is webpackChunk rather than the bare word webpack: being believed requires .p= to sit
// next to the runtime marker, see publicpath_marker_test.go)
func TestWebpackPublicPathSkipsUnusableCandidates(t *testing.T) {
	u, _ := url.Parse("https://ex.com/_next/static/chunks/w.js")
	got := webpackPublicPath(`/*webpackChunk*/ a.p="_next/";b.p="/x";c.p="/good/";d.p="/later/"`, u)
	if got == nil || got.String() != "https://ex.com/good/" {
		t.Errorf("the first usable /good/ should be taken, got %v", got)
	}
	if webpackPublicPath(`a.p="/good/"`, u) != nil {
		t.Error("with no trace of webpack it should not be believed")
	}
}
