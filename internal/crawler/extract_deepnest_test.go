package crawler

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"testing"
)

// Pages nested too deep: the Parse of x/net/html errors out and gives up on the whole page as soon as
// there are more than 512 nested open elements, and Extract originally handled that error by returning
// an empty result -- every link / form / script on the page silently went to zero, and the report
// showed nothing unusual.
// A forum's post list or an old CMS's loop template triggers it by missing a single </div> / </font> /
// </center>.
// This group guards two things: that it is still readable when triggered (parsefallback.go), and that
// not one byte changes when it is not triggered.

const deepBase = "https://ex.com/dir/page.html"

// deepTail is a set of "useful content" placed at the end of the deep nesting: one link, one form with
// a field, and one external script.
const deepTail = `<a href="/deep">x</a><form action="/f" method="post"><input name="q"></form><script src="/s.js"></script>`

func deepPage(open string, n int, tail string) []byte {
	return []byte("<html><body>" + strings.Repeat(open, n) + tail)
}

func extractDeep(t *testing.T, body []byte) *PageInfo {
	t.Helper()
	u, err := url.Parse(deepBase)
	if err != nil {
		t.Fatal(err)
	}
	return Extract(u, body)
}

func assertDeepTail(t *testing.T, info *PageInfo, what string) {
	t.Helper()
	if !hasLink(info.Links, "https://ex.com/deep") {
		t.Errorf("%s: the link /deep is lost, Links=%v", what, info.Links)
	}
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/f" {
			f = x
		}
	}
	if f == nil {
		t.Errorf("%s: the form /f is lost, Forms=%d", what, len(info.Forms))
	} else if _, ok := f.Fields["q"]; !ok || f.Method != "POST" {
		t.Errorf("%s: the fields / method of the form /f are wrong: %s %v", what, f.Method, f.Fields)
	}
	found := false
	for _, s := range info.Scripts.External {
		if s == "https://ex.com/s.js" {
			found = true
		}
	}
	if !found {
		t.Errorf("%s: the external script /s.js is lost, Scripts=%v", what, info.Scripts.External)
	}
}

// 600 levels of unclosed div: the link / form / script must all be readable (before the change all
// three were empty).
func TestExtractSurvivesDeepNesting(t *testing.T) {
	for _, open := range []string{"<div>", "<div class=bd>", "<font>", "<span>", "<center>", "<li><ul>"} {
		t.Run(strings.Trim(open, "<>"), func(t *testing.T) {
			info := extractDeep(t, deepPage(open, 700, deepTail))
			assertDeepTail(t, info, "700 levels "+open)
			if !info.ParsedFallback {
				t.Errorf("700 levels of %s should have gone through the fallback parse and left the flag behind", open)
			}
		})
	}
}

// Boundary: the depth the standard parser can still swallow and the depth it just cannot must read out
// the same things.
// (The flag only lights up on the fallback: for a page that parses normally not one byte of the
// behaviour changes.)
func TestDeepNestingBoundaryIsSeamless(t *testing.T) {
	ok := extractDeep(t, deepPage("<div>", 508, deepTail))
	over := extractDeep(t, deepPage("<div>", 510, deepTail))
	assertDeepTail(t, ok, "508 levels")
	assertDeepTail(t, over, "510 levels")
	if ok.ParsedFallback {
		t.Error("the standard parser can swallow 508 levels, it should not go through the fallback")
	}
	if !over.ParsedFallback {
		t.Error("the standard parser cannot swallow 510 levels (x/net/html's 512 stack cap), it should go through the fallback")
	}
	if extractDeep(t, []byte("<html><body><a href=/x>x</a></body></html>")).ParsedFallback {
		t.Error("an ordinary page should not go through the fallback")
	}
}

// The contents of a form in the fallback tree must not be flattened just because it is "deep": the
// selected item of a drop-down, the default text of a text area and the body of an inline script must
// all be there.
// The content of these hangs below their own node, and flattened into a leaf it cannot be read
// (select becomes rscan, the inline script becomes empty).
func TestDeepFallbackKeepsFormAndScriptContent(t *testing.T) {
	tail := `<form action="/g" method="post">` +
		`<select name="s"><option value="">pick</option><option value="b" selected>B</option><option value="c">C</option></select>` +
		`<textarea name="t">hello</textarea><input type="radio" name="r" value="1"><input type="radio" name="r" value="2" checked>` +
		`<button name="go" value="1">go</button></form>` +
		`<script>var u = "/api/inline/x?a=1";</script><noscript><a href="/ns/link">n</a></noscript><!-- <a href="/commented/link">c</a> -->`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/g" {
			f = x
		}
	}
	if f == nil {
		t.Fatalf("the form /g is lost")
	}
	if f.Fields["s"] != "b" || f.Fields["t"] != "hello" || f.Fields["r"] != "2" {
		t.Errorf("the default values of the deep form are wrong: %v (want s=b t=hello r=2)", f.Fields)
	}
	if len(info.Scripts.Inline) != 1 || !strings.Contains(info.Scripts.Inline[0], "/api/inline/x") {
		t.Errorf("the body of the inline script is lost: %v", info.Scripts.Inline)
	}
	for _, want := range []string{"https://ex.com/api/inline/x?a=1", "https://ex.com/ns/link", "https://ex.com/commented/link"} {
		if !hasLink(info.Links, want) {
			t.Errorf("missing %s (an inline script / noscript / a comment must be read the same way in the fallback tree), Links=%v", want, info.Links)
		}
	}
}

// control: the links, forms and scripts read out of the same page content must be identical whether it
// sits shallow (the standard parser) or deep (the fallback).
// This is the proof that "the fallback is not a second set of rules": only the shape of the tree
// differs.
func TestFallbackAgreesWithStandardParser(t *testing.T) {
	page := `<head><base href="/basedir/"><link rel="canonical" href="canon"><meta http-equiv="refresh" content="5;url=/meta/go"></head>
<a href="rel/a?x=1">a</a><area href="/area/b"><iframe src="/frame/c" srcdoc="&lt;a href='/sd/d'&gt;"></iframe>
<div data-url="/data/e?y=2" data-search-url="/data/search?q=1" onclick="location.href='/click/f'">x</div>
<form action="act" method="post" enctype="multipart/form-data"><input name="n" value="v"><select name="sel"><option>o1<option>o2</select>
<input type="checkbox" name="cb" value="1"><button formaction="/fa/g" name="b">go</button></form>
<form><input name="e"></form>
<script src="/js/h.js"></script><script>fetch("/api/i/j?k=1")</script><noscript><a href="/ns/k">k</a></noscript>
<!-- <a href="/c/l">l</a> --><noframes><a href="/nf/m">m</a></noframes>`
	norm := extractDeep(t, []byte("<html>"+page+"</html>"))
	deep := extractDeep(t, deepPage("<div>", 600, page))
	if norm.ParsedFallback || !deep.ParsedFallback {
		t.Fatalf("the fixture did not split into the two paths as expected: shallow fallback=%v deep fallback=%v", norm.ParsedFallback, deep.ParsedFallback)
	}
	sorted := func(x []string) string {
		y := append([]string(nil), x...)
		sort.Strings(y)
		return strings.Join(y, "\n")
	}
	if a, b := sorted(norm.Links), sorted(deep.Links); a != b {
		t.Errorf("the links do not agree\nshallow:\n%s\ndeep:\n%s", a, b)
	}
	if a, b := sorted(norm.Scripts.External), sorted(deep.Scripts.External); a != b {
		t.Errorf("the external scripts do not agree\nshallow:\n%s\ndeep:\n%s", a, b)
	}
	form := func(info *PageInfo) string {
		var out []string
		for _, f := range info.Forms {
			var kv []string
			for _, k := range f.Order {
				kv = append(kv, k+"="+f.Fields[k])
			}
			out = append(out, fmt.Sprintf("%s %s %s [%s]", f.Method, f.Action, f.Enctype, strings.Join(kv, ",")))
		}
		return strings.Join(out, "\n")
	}
	if a, b := form(norm), form(deep); a != b {
		t.Errorf("the forms do not agree\nshallow:\n%s\ndeep:\n%s", a, b)
	}
	if len(norm.Scripts.Inline) != len(deep.Scripts.Inline) {
		t.Errorf("the number of inline scripts does not agree: %d vs %d", len(norm.Scripts.Inline), len(deep.Scripts.Inline))
	}
}

// The node count of the fallback tree has a cap: the bytes beyond it are simply not read, the flag
// lights up, the memory is bounded.
// (An 8 MB page holds a million tags at worst, and without a ceiling that needs 130 MB-class
// instantaneous memory.)
func TestFallbackNodeBudgetBoundsTheTree(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>" + strings.Repeat("<div>", 600))
	for i := 0; i < maxFallbackNodes+20000; i++ {
		fmt.Fprintf(&b, `<a href="/n/%d">x</a>`, i)
	}
	info := extractDeep(t, []byte(b.String()))
	if !info.ParsedFallback || !info.FallbackTruncated {
		t.Errorf("going over the node cap should leave both flags, ParsedFallback and FallbackTruncated: %v %v", info.ParsedFallback, info.FallbackTruncated)
	}
	if n := len(info.Links); n == 0 || n > maxFallbackNodes {
		t.Errorf("the number of links read, %d, should be within (0, %d]", n, maxFallbackNodes)
	}
	if !hasLink(info.Links, "https://ex.com/n/0") {
		t.Error("a link within the cap must be read as usual")
	}
}

// Unclosed options must not nest one level inside another (nested deep they push the fields after the
// drop-down out of the form).
func TestFallbackUnclosedOptionsDoNotNest(t *testing.T) {
	tail := `<form action="/a"><select name="s">` + strings.Repeat(`<option value="v">t`, 300) +
		`</select><input name="after"></form>`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	if len(info.Forms) != 1 {
		t.Fatalf("1 form should be read, got %d", len(info.Forms))
	}
	f := info.Forms[0]
	if f.Fields["s"] != "v" {
		t.Errorf("the value of the drop-down after 300 unclosed options is wrong: %q", f.Fields["s"])
	}
	if _, ok := f.Fields["after"]; !ok {
		t.Errorf("the field after, which follows the drop-down, is lost: %v", f.Fields)
	}
}

// A nested <form> start tag is ignored as the spec says (identical to the standard parser): the fields
// of the inner one are merged into the outer form, and only 1 form is read.
func TestFallbackNestedFormStartTagIsIgnored(t *testing.T) {
	tail := `<form action="/a"><form action="/b"><input name="x"></form>`
	info := extractDeep(t, deepPage("<div>", 600, tail))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/a" {
		t.Fatalf("the nested <form> should be ignored, leaving only the outer /a, got %d", len(info.Forms))
	}
	if _, ok := info.Forms[0].Fields["x"]; !ok {
		t.Errorf("the field x of the inner form should be merged into the outer form: %v", info.Forms[0].Fields)
	}
	std := extractDeep(t, []byte("<html><body>"+tail))
	if len(std.Forms) != len(info.Forms) || std.Forms[0].Action != info.Forms[0].Action {
		t.Errorf("the fallback and the standard parser should reach the same conclusion about a nested form: standard %d vs fallback %d", len(std.Forms), len(info.Forms))
	}
}

// The end tags of elements that were flattened into leaves because they went over the depth cap must be
// eaten in pairs -- otherwise one extra </div> pops a level that really is on the stack (even the one
// wrapping the form) too early, and the fields after the form fall outside the form.
// Fixture: the form is at level 394, 20 more divs are opened inside the form (6 pushed on the stack, 14
// over the cap and treated as leaves), and after the 20 </div> there is one more field.
func TestFallbackStrayEndTagsDoNotCloseTheForm(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>" + strings.Repeat("<div>", 390))
	b.WriteString(`<form action="/h" method="post">` + strings.Repeat("<div>", 20))
	b.WriteString(`<input name="deep1">` + strings.Repeat("</div>", 20) + `<input name="late"></form><a href="/after-form">x</a>`)
	b.WriteString(strings.Repeat("<span>", 600)) // after the form, pile up past the parser's 512-level cap again to trigger the fallback
	// Once the page goes over maxOwnPassBytes, formown.go's "parser form pointer" completion no longer
	// runs (see pointerControls); what is being tested here is the structure of the fallback tree
	// itself, so that completion must not be allowed to rescue the field.
	b.WriteString("<p>" + strings.Repeat("x", maxOwnPassBytes) + "</p>")
	info := extractDeep(t, []byte(b.String()))
	if !info.ParsedFallback {
		t.Fatal("the fixture should trigger the fallback")
	}
	var f *Form
	for _, x := range info.Forms {
		if x.Action == "https://ex.com/h" {
			f = x
		}
	}
	if f == nil {
		t.Fatalf("the form /h is lost, got %d forms", len(info.Forms))
	}
	for _, name := range []string{"deep1", "late"} {
		if _, ok := f.Fields[name]; !ok {
			t.Errorf("the field %s is lost: %v", name, f.Fields)
		}
	}
	if !hasLink(info.Links, "https://ex.com/after-form") {
		t.Errorf("the link after the form is lost: %v", info.Links)
	}
}
