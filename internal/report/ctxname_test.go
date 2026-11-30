package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// allContexts is every context defined in model.
//
// Writing this list out by hand is deliberate: adding a new context means coming here to add a
// line, and that trip is exactly what trips the two checks below, reminding you to fill in the
// display name and the UI entry while you are at it.
var allContexts = []model.Context{
	model.CtxHTMLText, model.CtxHTMLComment,
	model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
	model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
	model.CtxEventHandler,
	model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
	model.CtxScriptBlock, model.CtxScriptComment,
	model.CtxStyleBlock, model.CtxRCDATA,
}

// Every context has to have a display name; the raw enum value must not leak to the user.
//
// Leaving one out raises no error, it only makes something like script_regex show up in the report
// -- and reading that out to a bounty platform's reviewer makes the tool look unfinished.
func TestEveryContextHasADisplayName(t *testing.T) {
	for _, c := range allContexts {
		got := contextLabel(c)
		if got == "" || got == string(c) {
			t.Errorf("context %s has no display name, got %q", c, got)
		}
	}
}

// The UI's dictionary table has to keep up as well.
//
// That table lives in i18n.js, which Go's tests cannot reach, so this reads the file and looks for
// the strings directly. A clumsy approach, but an effective one: tag_name, script_template and
// script_comment are three entries that went missing this way for a long time, and the UI showed
// the raw enum value instead.
func TestUIHasLabelForEveryContext(t *testing.T) {
	path := filepath.Join("..", "web", "ui", "i18n.js")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("the UI dictionary file could not be read, skipping: %v", err)
	}
	src := string(b)

	// First locate the CTX_NAMES table. There are other en: tables elsewhere in the file, so
	// without anchoring on CTX_NAMES first the slice would land in the wrong region and the test
	// would hand out a baffling verdict.
	tbl := strings.Index(src, "CTX_NAMES")
	if tbl < 0 {
		t.Fatal("cannot find CTX_NAMES in i18n.js")
	}
	rest := src[tbl:]
	enStart := strings.Index(rest, "en: {")
	if enStart < 0 {
		t.Fatal("cannot find the en table in CTX_NAMES")
	}
	en := rest[enStart:]
	if end := strings.Index(en, "};"); end > 0 {
		en = en[:end]
	}

	for _, c := range allContexts {
		key := string(c) + ":"
		if !strings.Contains(en, key) {
			t.Errorf("the UI dictionary is missing %s", c)
		}
	}
}

// allLocations is every parameter location defined in model.
var allLocations = []model.ParamLocation{
	model.LocQuery, model.LocForm, model.LocJSON, model.LocMulti,
	model.LocHeader, model.LocCookie, model.LocPath, model.LocFragment,
	model.LocBrowser,
}

// Every location has to have a display name.
//
// Leaving one out puts the enum value straight into the report. Every non-URL DOM source used to
// be labelled fragment, and the report read "parameter localStorage (fragment)" -- the location
// itself was wrong, and with no translation on top of it, one finding carried two things to be
// suspicious about.
func TestEveryLocationHasADisplayName(t *testing.T) {
	for _, l := range allLocations {
		got := locationLabel(l)
		if got == "" || got == string(l) {
			t.Errorf("location %s has no display name, got %q", l, got)
		}
	}
}

// A non-URL browser-side input source must no longer be labelled a URL fragment.
func TestBrowserSourceIsNotLabelledAsFragment(t *testing.T) {
	if locationLabel(model.LocBrowser) == locationLabel(model.LocFragment) {
		t.Error("a browser-side input source and a URL fragment must be two different wordings")
	}
}

// The UI's location dictionary table has to be complete as well.
func TestUIHasLabelForEveryLocation(t *testing.T) {
	path := filepath.Join("..", "web", "ui", "i18n.js")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("the UI dictionary file could not be read, skipping: %v", err)
	}
	src := string(b)

	tbl := strings.Index(src, "LOC_NAMES")
	if tbl < 0 {
		t.Fatal("cannot find LOC_NAMES in i18n.js")
	}
	rest := src[tbl:]
	enStart := strings.Index(rest, "en: {")
	if enStart < 0 {
		t.Fatal("cannot find the en table in LOC_NAMES")
	}
	en := rest[enStart:]
	if end := strings.Index(en, "};"); end > 0 {
		en = en[:end]
	}

	for _, l := range allLocations {
		key := string(l) + ":"
		if !strings.Contains(en, key) {
			t.Errorf("the UI dictionary is missing the location %s", l)
		}
	}
}
