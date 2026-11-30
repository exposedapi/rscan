package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// When the destructive intent is written on something that "is not a clickable submit control", the form
// must be dropped as well.
//
// Why this rule is needed: formIsDestructive's second criterion used to be
// submitTotal > 0 && submitBenign == 0, and submitTotal only counts "clickable submit buttons". So for
// the four shapes below submitTotal is always 0 and the criterion never holds -- a bulk-delete form only
// had to write its button as disabled / type=button / simply use an <a>, and it would be registered as a
// benign form; the probing stage really did POST to it, with the form's own valid CSRF token still in
// the body.
// Measured on 2026-10-09 against the code deployed at the time: all four shapes, 4/4, slipped through.
func TestDestructiveIntentWithoutClickableSubmit(t *testing.T) {
	base, _ := url.Parse("http://example.test/admin")

	cases := []struct {
		name   string
		inner  string
		drop   bool
		method string // empty = post
	}{
		// -- must be dropped --
		{"disabled submit delete button", `<button type="submit" disabled>Delete selected</button>`, true, ""},
		{"type=button delete button", `<button type="button">Delete selected</button>`, true, ""},
		{"input type=button delete button", `<input type="button" value="Delete selected">`, true, ""},
		{"input type=reset delete button", `<input type="reset" value="Delete all">`, true, ""},
		{"no button, carried by an <a>", `<a href="#" class="btn-danger">Delete selected</a>`, true, ""},
		{"no button, a div with role=button", `<div role="button">清空回收站</div>`, true, ""},
		{"icon <a> relies on title", `<a href="#" title="Delete selected">×</a>`, true, ""},
		{"chinese delete selected", `<button type="button">删除所选</button>`, true, ""},
		{"korean delete", `<button type="button">삭제</button>`, true, ""},
		{"uppercase DELETE ALL", `<input type="button" value="DELETE ALL">`, true, ""},

		// -- must be kept (this new criterion must not drop anything extra) --
		{"benign submit", `<button type="submit">Search</button>`, false, ""},
		{"benign type=button", `<button type="button">Apply filters</button>`, false, ""},
		{"benign <a>", `<a href="/help">Help</a>`, false, ""},
		{"<a> has only one glyph, no title", `<a href="#">×</a>`, false, ""},
		{"Drop down is not drop table", `<button type="button">Drop down</button>`, false, ""},
		{"title is a sentence carrying a delete word along, but the button has visible text", `<button type="button" title="Search or delete filters">Search</button>`, false, ""},
		// A GET form does not look at this evidence: submitting with the default values is a read and
		// cannot delete anything, while buttons like "Remove filter / Clear" are extremely common on
		// search boxes (the existing guard TestBenignFormsKept already holds this shape).
		// The POST of the same shape right beside it must be dropped -- only the two together show that
		// the restriction is keyed on the "verb" and not on coincidence.
		{"GET + type=button Remove filter: kept", `<button type="button">Remove filter</button>`, false, "get"},
		{"POST + type=button Remove filter: dropped", `<button type="button">Remove filter</button>`, true, "post"},
		{"GET + <a> Delete selected: kept", `<a href="#">Delete selected</a>`, false, "get"},
		// When there is a clickable submit button, this new criterion never counts for anything -- the
		// behaviour is word for word what it was before it was added.
		{"Save + a greyed-out Delete: still kept because of Save", `<button type="submit">Save</button><button type="submit" disabled>Delete</button>`, false, ""},
		{"Save + a type=button Delete: still kept", `<button type="submit">Save</button><button type="button">Delete</button>`, false, ""},
	}

	for _, c := range cases {
		m := c.method
		if m == "" {
			m = "post"
		}
		doc := `<html><body><form method="` + m + `" action="/admin/bulk">` +
			`<input type="hidden" name="csrf" value="t0ken">` +
			`<input type="checkbox" name="ids" value="id0">` +
			c.inner + `</form></body></html>`
		info := Extract(base, []byte(doc))
		dropped := len(info.Forms) == 0 && info.DroppedForms > 0
		if dropped != c.drop {
			verb := "be kept"
			if c.drop {
				verb = "be dropped"
			}
			t.Errorf("%s: should %s, got registered=%d dropped=%d", c.name, verb, len(info.Forms), info.DroppedForms)
		}
	}
}

// When a form with formaction buttons is judged destructive, the whole form, variants included, must not
// be registered.
//
// Note that what this test proves is "it is dropped cleanly" (extractForm returns as soon as
// formIsDestructive is true and never goes on to build the variants), **not** "the evidence was carried
// over by applyOverride" -- the latter changes no verdict at all today, for the reason given in the
// comment on the deadDestructive line in extractmore.go. Deleting that line will not turn this test red,
// and that is expected.
func TestDestructiveFormDropsItsFormactionVariantsToo(t *testing.T) {
	base, _ := url.Parse("http://example.test/admin")
	doc := `<html><body><form method="post" action="/admin/save">` +
		`<input type="hidden" name="csrf" value="t0ken">` +
		`<input type="checkbox" name="ids" value="id0">` +
		`<button type="button">Delete selected</button>` +
		`<button type="submit" formaction="/admin/bulk" disabled>Go</button>` +
		`</form></body></html>`
	info := Extract(base, []byte(doc))
	if len(info.Forms) != 0 {
		var acts []string
		for _, f := range info.Forms {
			acts = append(acts, f.Action)
		}
		t.Errorf("the whole form (formaction variants included) should be dropped, got %d registered: %v", len(info.Forms), acts)
	}
	if info.DroppedForms == 0 {
		t.Error("a drop must be counted, otherwise it cannot be seen in the coverage report")
	}
}

// This criterion only looks at the evidence when there is "no clickable submit control", so it should
// not change any existing behaviour.
// This pins the boundary directly: when there is one clickable benign submit button, the form is kept as
// before even if it is surrounded by piles of destructive text.
func TestDeadDestructiveOnlyAppliesWithoutClickableSubmit(t *testing.T) {
	base, _ := url.Parse("http://example.test/admin")
	doc := `<html><body><form method="post" action="/admin/save">` +
		`<input type="text" name="q" value="x">` +
		`<a href="#">Delete selected</a><div role="button">清空</div>` +
		`<input type="button" value="Delete all">` +
		`<button type="submit">Save</button>` + // the only clickable submit control, and it is benign
		`</form></body></html>`
	info := Extract(base, []byte(doc))
	if len(info.Forms) != 1 {
		t.Fatalf("it must be kept when there is a clickable benign submit button, got registered=%d dropped=%d", len(info.Forms), info.DroppedForms)
	}
	if !strings.Contains(strings.Join(info.Forms[0].Order, ","), "q") {
		t.Errorf("the field should still be there: %v", info.Forms[0].Order)
	}
}
