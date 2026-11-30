package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// This group of tests guards "a form control's ownership is computed by the spec": form=ID, and the
// parser's form pointer (table layouts).
//
// A control's owner is not only of the ancestor kind. In <table><form><tr><td><input> the parser puts
// the <form> outside the table and pops it straight off again, the input lands inside the cell and is
// not a descendant -- such a form used to parse out zero fields (a POST form with zero fields registers
// no injection point at all).
// Everything only "tops up" fields and removes none of the existing ones; this is not "any input on the
// page counts" (that rule was rejected, see TestOrphanControlsStillNotRegistered).

func fieldsOf(info *PageInfo, action string) map[string]string {
	for _, f := range info.Forms {
		if f.Action == action {
			return f.Fields
		}
	}
	return nil
}

func TestFormControlOwnership(t *testing.T) {
	cases := []struct {
		name, html, action string
		want               []string
	}{
		{"form-attr-before-form", `<input name=ext form=F1><form id=F1 action="/c" method=post><input name=int></form>`, "https://ex.com/c", []string{"ext", "int"}},
		{"form-attr-after-form", `<form id=F1 action="/c" method=post><input name=int></form><textarea name=ta form=F1>x</textarea><select name=se form=F1><option value=o1>a</option></select>`, "https://ex.com/c", []string{"int", "ta", "se"}},
		{"table-form-before-tr", `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`, "https://ex.com/c", []string{"z"}},
		{"table-form-inside-tr", `<table><tr><form action="/c" method=post><td><input name=y></td></tr></table>`, "https://ex.com/c", []string{"y"}},
		{"form-spans-two-cells", `<table><tr><td><form action="/c" method=post><input name=q></td><td><input name=w><input name=go type=submit value=Go></td></tr></table></form>`, "https://ex.com/c", []string{"q", "w", "go"}},
		{"form-spans-two-rows", `<table><tr><td><form action="/c" method=post><input name=a></td></tr><tr><td><select name=b><option>1</option></select><textarea name=c>t</textarea></td></tr></table></form>`, "https://ex.com/c", []string{"a", "b", "c"}},
	}
	for _, c := range cases {
		info := guardForms(t, c.html)
		f := fieldsOf(info, c.action)
		if f == nil {
			t.Errorf("%s: form %s was not registered, got %v", c.name, c.action, formActions(info))
			continue
		}
		for _, w := range c.want {
			if _, ok := f[w]; !ok {
				t.Errorf("%s: field %s should belong to this form, got %v", c.name, w, f)
			}
		}
	}
}

// The default value of a form=ID select follows the same rule as a descendant select: when there is a
// selected option it is taken, otherwise the first option with content (a placeholder option counts too).
func TestFormAttrControlValues(t *testing.T) {
	info := guardForms(t, `<select name=se form=F1><option value="">pick</option><option value=o2>b</option></select><select name=sf form=F1><option value=x>x</option><option value=o3 selected>c</option></select><form id=F1 action="/c"><input name=q></form>`)
	f := fieldsOf(info, "https://ex.com/c")
	if f["se"] != "pick" || f["sf"] != "o3" {
		t.Errorf("the default values of the form= selects should be se=pick sf=o3, got %v", f)
	}
}

// A descendant control that writes form=<another form> does not belong to the enclosing form; it belongs
// to the one it points at.
func TestFormAttrDescendantBelongsToOtherForm(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=a1><input name=moved form=B></form>
		<form id=B action="/b" method=post><input name=b1></form>`)
	a, b := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["moved"]; has {
		t.Errorf("moved writes form=B, it should not stay in A: %v", a)
	}
	if _, has := b["moved"]; !has {
		t.Errorf("moved should belong to B: %v", b)
	}
	if _, has := a["a1"]; !has {
		t.Errorf("A's own field must not be lost: %v", a)
	}
}

// control: form= pointing at an id that does not exist on the page, or at its own id -- the control stays
// in its original form, just as before.
func TestFormAttrUnknownOrSelfIdKeepsEnclosing(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=x form=nosuch><input name=y form=A><input name=z></form>`)
	f := fieldsOf(info, "https://ex.com/a")
	for _, n := range []string{"x", "y", "z"} {
		if _, has := f[n]; !has {
			t.Errorf("%s should stay in A: %v", n, f)
		}
	}
}

// A submit button outside the form, pointed in by form=ID and carrying formaction, must produce a variant
// too; a descendant button that writes form=<something else> does not count as the enclosing form's.
func TestFormActionButtonOutsideFormAndForeignButton(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=t><button formaction="/mine" form=A>m</button><button formaction="/theirs" form=B>t</button></form>
		<form id=B action="/b" method=post><input name=u></form>
		<button form=A formaction="/outside">o</button>`)
	got := strings.Join(formActions(info), " | ")
	for _, want := range []string{"/mine", "/outside", "/theirs"} {
		if !strings.Contains(got, want) {
			t.Errorf("variant %s is missing: %s", want, got)
		}
	}
	// the /theirs variant should carry B's field u, not A's t
	for _, f := range info.Forms {
		if strings.HasSuffix(f.Action, "/theirs") {
			if _, has := f.Fields["u"]; !has {
				t.Errorf("the /theirs variant should carry B's field: %v", f.Fields)
			}
			if _, has := f.Fields["t"]; has {
				t.Errorf("the /theirs variant should not carry A's field: %v", f.Fields)
			}
		}
		if strings.HasSuffix(f.Action, "/outside") {
			if _, has := f.Fields["t"]; !has {
				t.Errorf("the /outside variant should carry A's field: %v", f.Fields)
			}
		}
	}
}

// control (the rejected "names of inputs with no form"): an input on the page that belongs to no form
// must not be stuffed into just any form.
func TestOrphanControlsStillNotRegistered(t *testing.T) {
	info := guardForms(t, `<input name=orphan_before><form action="/a" method=post><input name=x></form><input name=orphan_after>
		<div><input name=orphan_div></div><form action="/b" method=post><input name=y></form>`)
	for _, act := range []string{"https://ex.com/a", "https://ex.com/b"} {
		for n := range fieldsOf(info, act) {
			if strings.HasPrefix(n, "orphan") {
				t.Errorf("%s should not swallow the loose control %s from the page", act, n)
			}
		}
	}
}

// control: a page with a normal structure (every control inside a form) parses to the same result and
// does not trigger the pointer scan.
func TestOrdinaryFormsUnchangedAndNoPointerPass(t *testing.T) {
	body := `<html><body><form action="/a" method=post><input name=x value=1><select name=s><option value=o>o</option></select></form>
		<form action="/b"><input name=q><button name=go value=1>Go</button></form></body></html>`
	info := guardForms(t, body)
	if len(info.Forms) != 2 || len(info.Forms[0].Fields) != 2 || len(info.Forms[1].Fields) != 2 {
		t.Fatalf("an ordinary form should parse exactly as before, got %v", info.Forms)
	}
	doc := mustParseHTML(t, body)
	o := newFormOwn(doc, []byte(body))
	if o.orphans {
		t.Error("there is no loose named control, orphans should be false")
	}
	for _, f := range o.forms {
		if got := o.pointerControls(f); got != nil {
			t.Errorf("a page with no loose control should not have anything topped up: %v", got)
		}
	}
	if o.ptrDone {
		t.Error("a page with no loose control should not pay for the pointer scan pass")
	}
	// A page with no form at all: there are loose controls, but there is no form to top up, so again no scan
	body2 := `<html><body><input name=q><div><input name=w></div></body></html>`
	o2 := newFormOwn(mustParseHTML(t, body2), []byte(body2))
	if o2.nForms != 0 || o2.ptrDone {
		t.Errorf("a page with no form should not be scanned: %+v", o2)
	}
}

// Fail-safe: when the number of forms found by the scan does not line up with the document's, not a
// single control is topped up.
func TestPointerPassFailsSafeOnOrdinalMismatch(t *testing.T) {
	body := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	o := newFormOwn(mustParseHTML(t, body), []byte(body))
	if got := o.pointerControls(o.forms[0]); len(got) != 1 {
		t.Fatalf("baseline: z should be topped up, got %v", got)
	}
	o2 := newFormOwn(mustParseHTML(t, body), []byte(body))
	o2.nForms++ // simulates "the document's form count does not line up with the lexical scan"
	if got := o2.pointerControls(o2.forms[0]); got != nil {
		t.Errorf("when the indices do not line up nothing should be topped up, got %v", got)
	}
}

// The lexical scan only handles pages within maxOwnPassBytes: beyond that nothing is scanned (rather
// than scanning half of it), and at worst this one top-up is missing.
func TestPointerPassSkippedOnHugePage(t *testing.T) {
	small := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	if f := fieldsOf(guardForms(t, small), "https://ex.com/c"); f["z"] == "" {
		t.Fatalf("baseline: a small page should have z topped up, got %v", f)
	}
	huge := small + "<!--" + strings.Repeat("x", maxOwnPassBytes) + "-->"
	if f := fieldsOf(guardForms(t, huge), "https://ex.com/c"); len(f) != 0 {
		t.Errorf("a page beyond maxOwnPassBytes should not get the pointer top-up, got %v", f)
	}
}

// The parser ignores a nested <form> while the pointer is non-empty (so does the browser): the second
// form does not count as a form, and the controls inside it belong to the first.
// The lexical scan has to count forms by this same rule, otherwise the indices do not line up and the
// fields in a table layout are lost all over again.
func TestPointerPassIgnoresNestedFormTag(t *testing.T) {
	info := guardForms(t, `<table><form action="/a" method=post><tr><td><form action="/b" method=post><input name=n></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/a" {
		t.Fatalf("a nested <form> should be ignored, got %v", formActions(info))
	}
	if _, has := info.Forms[0].Fields["n"]; !has {
		t.Errorf("n should belong to the first form, got %v", info.Forms[0].Fields)
	}
}

// The topped-up fields have a cap, and not one of the form's own descendant fields is cut (a large form
// must not lose fields because of this cap).
func TestOwnershipAdditionsCappedDescendantsNot(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=F action="/c" method=post>`)
	for i := 0; i < maxFieldsPerForm+20; i++ {
		fmt.Fprintf(&b, `<input name=d%d>`, i)
	}
	b.WriteString(`</form>`)
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, `<input name=extra%d form=F>`, i)
	}
	f := fieldsOf(guardForms(t, b.String()), "https://ex.com/c")
	if len(f) != maxFieldsPerForm+20 {
		t.Errorf("every descendant field should be kept (%d), and a form that is already full gets no top up, got %d", maxFieldsPerForm+20, len(f))
	}

	var c strings.Builder
	c.WriteString(`<form id=F action="/c" method=post><input name=own></form>`)
	for i := 0; i < maxFieldsPerForm+30; i++ {
		fmt.Fprintf(&c, `<input name=extra%d form=F>`, i)
	}
	f = fieldsOf(guardForms(t, c.String()), "https://ex.com/c")
	if len(f) != maxFieldsPerForm {
		t.Errorf("the topped-up fields should be capped at %d, got %d", maxFieldsPerForm, len(f))
	}
}

// A topped-up destructive submit button must count as well: when the only submit of a table-layout form
// is Delete, topping up its fields must never make the scanner start probing it.
func TestPointerOwnedDestructiveSubmitStillDropsForm(t *testing.T) {
	info := guardForms(t, `<table><form action="/c" method=post><tr><td><input name=z></td><td><input type=submit value="Delete"></td></tr></form></table>`)
	if len(info.Forms) != 0 {
		t.Errorf("the only submit in the table layout is Delete, it should be dropped, got %v", formActions(info))
	}
	info = guardForms(t, `<input type=submit form=F value="Sign out"><form id=F action="/c" method=post><input name=z></form>`)
	if len(info.Forms) != 0 {
		t.Errorf("the only submit pointed in by form= is Sign out, it should be dropped, got %v", formActions(info))
	}
}

// end-to-end: after a real crawl the POST injection points of these two kinds of form are registered
// (previously there was not a single one).
func TestCrawlRegistersOwnedFormFields(t *testing.T) {
	index := `<html><body>
<table><form action="/fostered" method="post"><tr><td><input name="fos_a"></td></tr></form></table>
<input name="ext_a" form="F1"><form id="F1" action="/formattr" method="post"><input name="int_a"></form>
</body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/" {
			fmt.Fprint(w, index)
			return
		}
		fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer srv.Close()
	c := crawlStaticFarm(t, srv)
	keys := strings.Join(rcPointKeys(c, srv.URL), "\n")
	for _, want := range []string{"POST /fostered form:fos_a", "POST /formattr form:ext_a", "POST /formattr form:int_a"} {
		if !strings.Contains(keys, want) {
			t.Errorf("missing injection point %q, got:\n%s", want, keys)
		}
	}
}
