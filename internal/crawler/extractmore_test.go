package crawler

import (
	"net/url"
	"strings"
	"testing"
)

func extractOf(t *testing.T, body string) *PageInfo {
	t.Helper()
	base, err := url.Parse("https://ex.com/page/")
	if err != nil {
		t.Fatalf("base URL parse failed: %v", err)
	}
	return Extract(base, []byte(body))
}

func formActions(info *PageInfo) []string {
	var out []string
	for _, f := range info.Forms {
		out = append(out, f.Method+" "+f.Action)
	}
	return out
}

func hasForm(info *PageInfo, want string) bool {
	for _, a := range formActions(info) {
		if a == want {
			return true
		}
	}
	return false
}

// ---------- formaction ----------

// A formaction on a submit button is a whole independent endpoint, and it brings the form's entire
// set of fields along with it.
// Missing it amounts to missing a POST endpoint with parameters, which is the most valuable of the
// four gaps.
// (The text of the third button must not be a destructive-class word such as "Clear / Delete": a
// formaction button whose label is of the destructive class produces no variant, see
// TestDestructiveLabelFormactionVariantSkipped. What is to be verified here is "a formaction becomes
// an endpoint" itself.)
func TestFormActionOverrideBecomesItsOwnEndpoint(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="doc" value="1">
		<button formaction="/admin/export">Export</button>
		<input type="submit" formaction="/admin/purge" value="Batch process">
	</form>`)

	for _, want := range []string{
		"POST https://ex.com/save",
		"POST https://ex.com/admin/export",
		"POST https://ex.com/admin/purge",
	} {
		if !hasForm(info, want) {
			t.Errorf("missing endpoint %s, got %v", want, formActions(info))
		}
	}
}

// A variant has to carry the original form's fields along. With only an action and no fields the
// injection point is empty, which amounts to knowing such an endpoint exists while not being able to
// send a single parameter into it.
func TestFormActionOverrideCarriesFields(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="title" value="hi">
		<input name="body" value="text">
		<button formaction="/admin/export">Export</button>
	</form>`)

	var variant *Form
	for _, f := range info.Forms {
		if strings.HasSuffix(f.Action, "/admin/export") {
			variant = f
		}
	}
	if variant == nil {
		t.Fatalf("no variant was derived, got %v", formActions(info))
	}
	if variant.Fields["title"] != "hi" || variant.Fields["body"] != "text" {
		t.Errorf("the variant did not carry the fields: %v", variant.Fields)
	}
	if len(variant.Order) != 2 {
		t.Errorf("the field order did not come along: %v", variant.Order)
	}
}

// The field map has to be a deep copy. If they share one map, filling a probe value into the variant
// changes the original form at the same time, the scans of the two endpoints contaminate each other,
// and in the results this kind of bug looks like "the target behaves oddly".
func TestFormActionOverrideDeepCopiesFields(t *testing.T) {
	info := extractOf(t, `<form method="post" action="/save">
		<input name="q" value="orig">
		<button formaction="/other">x</button>
	</form>`)
	if len(info.Forms) < 2 {
		t.Fatalf("there should be the original form plus a variant, got %v", formActions(info))
	}
	info.Forms[1].Fields["q"] = "probe"
	if info.Forms[0].Fields["q"] != "orig" {
		t.Errorf("changing the variant contaminated the original form: original form q = %q", info.Forms[0].Fields["q"])
	}
}

// The browser pays no attention at all to a formaction on type=button / type=reset.
// Following it to make a request conjures an endpoint out of thin air that does not exist -- that is
// a regression, not coverage.
func TestNonSubmitFormActionIsIgnored(t *testing.T) {
	info := extractOf(t, `<form action="/save">
		<button type="button" formaction="/not/an/endpoint">Button</button>
		<button type="reset" formaction="/also/not">Reset</button>
		<input type="text" formaction="/text/field">
	</form>`)

	for _, bad := range []string{"/not/an/endpoint", "/also/not", "/text/field"} {
		for _, a := range formActions(info) {
			if strings.Contains(a, bad) {
				t.Errorf("a formaction on a non-submitting element was taken as an endpoint: %s", a)
			}
		}
	}
	if len(info.Forms) != 1 {
		t.Errorf("there should be only the one original form, got %v", formActions(info))
	}
}

// A button with no type written is a submit button by default.
func TestBareButtonCountsAsSubmit(t *testing.T) {
	info := extractOf(t, `<form action="/save"><button formaction="/real">Go</button></form>`)
	if !hasForm(info, "GET https://ex.com/real") {
		t.Errorf("the submit-by-default button was not adopted, got %v", formActions(info))
	}
}

// formmethod overrides the form's method. Get the method wrong and the request is mostly turned away,
// which amounts to not scanning.
func TestFormMethodOverrideApplies(t *testing.T) {
	info := extractOf(t, `<form method="get" action="/search">
		<input name="q" value="x">
		<button formaction="/search" formmethod="post">Submit</button>
	</form>`)
	if !hasForm(info, "POST https://ex.com/search") {
		t.Errorf("formmethod did not take effect, got %v", formActions(info))
	}
}

// The same action turning up several times counts as only one endpoint.
func TestDuplicateFormActionsFoldTogether(t *testing.T) {
	info := extractOf(t, `<form action="/save">
		<button formaction="/x">1</button>
		<button formaction="/x">2</button>
		<button formaction="/x">3</button>
	</form>`)
	if len(info.Forms) != 2 {
		t.Errorf("duplicate actions should be merged into one, got %v", formActions(info))
	}
}

// A toolbar-style form must not blow the crawl queue open.
func TestFormOverridesAreCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form action="/save">`)
	for i := 0; i < 40; i++ {
		b.WriteString(`<button formaction="/op` + string(rune('a'+i%26)) + string(rune('0'+i/26)) + `">x</button>`)
	}
	b.WriteString(`</form>`)

	info := extractOf(t, b.String())
	if len(info.Forms) > formOverrideCap+1 {
		t.Errorf("variant count %d exceeds the cap %d(+the original form)", len(info.Forms)-1, formOverrideCap)
	}
}

// ---------- inline event handlers ----------

func TestEventHandlerNavigationIsExtracted(t *testing.T) {
	info := extractOf(t, `<div onclick="location.href='/go/here'">a</div>
		<span onmouseover="window.open('/hover/there')">b</span>
		<li ONCLICK="loadTab('/api/tab?id=1')">c</li>`)

	for _, want := range []string{
		"https://ex.com/go/here",
		"https://ex.com/hover/there",
		"https://ex.com/api/tab?id=1",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("missing %s, got %v", want, info.Links)
		}
	}
}

func TestEventHandlerAttrRecognition(t *testing.T) {
	for _, k := range []string{"onclick", "onmouseover", "ONCLICK", "onpointerrawupdate"} {
		if !eventHandlerAttr(k) {
			t.Errorf("%q should be recognised as an event handler", k)
		}
	}
	// Attributes that start with on but are not handlers must not be caught by mistake.
	// once/one/only are blocked by the minimum length -- the shortest real handler is onblur(6),
	// and stopping at 5 both leaves margin and keeps these few common words out.
	for _, k := range []string{"once", "on", "ondata-x", "on-click", "only", "one", "on_x", "onClick2"} {
		if eventHandlerAttr(k) {
			t.Errorf("%q should not be recognised as an event handler", k)
		}
	}
}

// With no path in the handler body nothing at all should be produced; do not take ordinary JS for a URL.
func TestEventHandlerWithoutPathYieldsNothing(t *testing.T) {
	info := extractOf(t, `<div onclick="doThing(1); return false">a</div>
		<div onclick="fmt('2024/01/02')">b</div>`)
	if len(info.Links) != 0 {
		t.Errorf("no link should have been extracted, got %v", info.Links)
	}
}

// ---------- noscript ----------

// A noscript usually holds a whole no-script fallback page set -- a parallel entry surface, often
// older.
// x/net/html keeps it as plain text, and without re-parsing the whole block is invisible.
func TestNoscriptContentIsParsed(t *testing.T) {
	info := extractOf(t, `<noscript>
		<a href="/nojs/home">Home</a>
		<form action="/nojs/search"><input name="q"></form>
	</noscript>`)

	if !hasLink(info.Links, "https://ex.com/nojs/home") {
		t.Errorf("the link inside the noscript was not extracted: %v", info.Links)
	}
	if !hasForm(info, "GET https://ex.com/nojs/search") {
		t.Errorf("the form inside the noscript was not extracted: %v", formActions(info))
	}
	// There may be only one. x/net/html currently keeps noscript content as plain text, so re-parsing
	// is the one and only chance of seeing it; but the day it changes to parsing by element, it will
	// be walked twice and the same form registered twice -- the injection points double along with
	// it, and the report is full of duplicates.
	if len(info.Forms) != 1 {
		t.Errorf("the form inside the noscript was registered twice: %v", formActions(info))
	}
}

// The nesting needs a floor, otherwise building one page of self-nesting noscript is enough to leave
// the extractor unable to spin out of it.
func TestNoscriptNestingIsBounded(t *testing.T) {
	body := `<noscript>&lt;noscript&gt;&lt;noscript&gt;&lt;a href="/deep"&gt;x&lt;/a&gt;&lt;/noscript&gt;&lt;/noscript&gt;</noscript>`
	done := make(chan struct{})
	go func() {
		defer close(done)
		extractOf(t, body)
	}()
	<-done // if it never comes out it is an infinite loop and the test fails on timeout
}

// ---------- no regressions ----------

// Not one of the things already being extracted may be lost.
func TestExistingExtractionUnaffected(t *testing.T) {
	info := extractOf(t, `<base href="https://ex.com/app/">
		<a href="one">1</a>
		<iframe src="/two"></iframe>
		<link href="/three">
		<object data="/four"></object>
		<embed src="/five">
		<meta http-equiv="refresh" content="0;url=/six">
		<form action="/seven"><input name="q"></form>
		<div data-url="/eight">x</div>
		<script>var u = "/nine";</script>`)

	for _, want := range []string{
		"https://ex.com/app/one",
		"https://ex.com/two",
		"https://ex.com/three",
		"https://ex.com/four",
		"https://ex.com/five",
		"https://ex.com/six",
		"https://ex.com/eight",
		"https://ex.com/nine",
	} {
		if !hasLink(info.Links, want) {
			t.Errorf("the existing capability regressed, %s is missing: %v", want, info.Links)
		}
	}
	if !hasForm(info, "GET https://ex.com/seven") {
		t.Errorf("the form regressed: %v", formActions(info))
	}
}

// On an ordinary page without these constructs the result must be word for word what it was before.
func TestPlainPageGainsNothingExtra(t *testing.T) {
	info := extractOf(t, `<html><body><a href="/a">a</a><a href="/b">b</a></body></html>`)
	if len(info.Links) != 2 {
		t.Errorf("the ordinary page gained extra links: %v", info.Links)
	}
	if len(info.Forms) != 0 {
		t.Errorf("the ordinary page gained extra forms: %v", formActions(info))
	}
}

// There are entries inside commented-out markup too.
//
// An admin link temporarily switched off before going live, an older navigation, the script given to
// old IE inside a conditional comment -- the URLs they point at are often still alive, while the page
// mentions them nowhere else.
// The HTML parser takes a comment as one whole stretch of text, and without re-parsing not one word
// of it is visible.
func TestCommentedOutMarkupIsExtracted(t *testing.T) {
	base := mustURL(t, "https://a.example.net/")
	body := []byte(`<html><body>
<a href="/live">in use</a>
<!-- <a href="/admin/legacy-panel?debug=1">old admin</a> -->
<!--[if lt IE 9]><script src="/js/ie-shim.js"></script><![endif]-->
<!-- <form action="/old/search"><input name="kw"></form> -->
</body></html>`)
	info := Extract(base, body)

	links := strings.Join(info.Links, " ")
	if !strings.Contains(links, "/admin/legacy-panel?debug=1") {
		t.Errorf("the link in the comment was not mined out: %v", info.Links)
	}
	if !strings.Contains(strings.Join(info.Scripts.External, " "), "/js/ie-shim.js") {
		t.Errorf("the script in the conditional comment was not mined out: %v", info.Scripts.External)
	}
	found := false
	for _, f := range info.Forms {
		if strings.Contains(f.Action, "/old/search") {
			found = true
		}
	}
	if !found {
		t.Errorf("the form in the comment was not mined out: %d forms", len(info.Forms))
	}
	// and of course what was already there must not be lost
	if !strings.Contains(links, "/live") {
		t.Errorf("the normal link was lost: %v", info.Links)
	}
}

// Comments such as a copyright header are not worth running through the parser.
//
// The threshold must be cheap: the vast majority of comments have not a single tag in them, and
// re-parsing every stretch is slower than parsing the whole page.
func TestBoringCommentsAreSkipped(t *testing.T) {
	for _, raw := range []string{
		" Copyright 2026 Example Inc. All rights reserved. ",
		" build: 3f2a91c ",
		" /section ",
		"",
		" <  ",
	} {
		if d, _, _ := commentDoc(raw); d != nil {
			t.Errorf("this comment stretch should not go through the parser: %q", raw)
		}
	}
}

// An over-long comment is not parsed -- stuffing a whole minified template into a comment is common
// practice.
func TestHugeCommentIsSkipped(t *testing.T) {
	raw := ` <a href="/x"> ` + strings.Repeat("x", maxCommentBytes)
	if d, _, _ := commentDoc(raw); d != nil {
		t.Error("a comment beyond the length cap should not be parsed")
	}
}

// Comment re-parsing needs a budget; a few hundred comment stretches on one page must not drag
// parsing down.
func TestCommentBudgetIsEnforced(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < commentBudget*3; i++ {
		b.WriteString(`<!-- <a href="/c` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `">x</a> -->`)
	}
	b.WriteString("</body></html>")
	info := Extract(mustURL(t, "https://a.example.net/"), []byte(b.String()))
	if len(info.Links) > commentBudget {
		t.Errorf("the comment budget did not take effect: %d mined out, cap %d", len(info.Links), commentBudget)
	}
	if len(info.Links) == 0 {
		t.Error("not one was mined out, the budget is too tight")
	}
}
