package crawler

import (
	"bytes"
	"net/url"
	"testing"

	"golang.org/x/net/html"
)

// this group of tests guards the form default values moving closer to "what a browser really submits": an empty action, select defaults, formenctype, method=dialog.

func mustParseHTML(t *testing.T, body string) *html.Node {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// per the spec an empty action submits to the document's own URL, not to where <base href> points.
func TestEmptyActionWithBaseSubmitsToDocumentURL(t *testing.T) {
	base, _ := url.Parse("https://ex.com/dir/page.html?x=1")
	for _, body := range []string{
		`<base href="/sub/"><form><input name=q></form>`,
		`<base href="/"><form method=post><input name=q></form>`,
		`<base href="https://ex.com/sub/"><form action=""><input name=q></form>`,
	} {
		info := Extract(base, []byte(body))
		if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/dir/page.html?x=1" {
			t.Errorf("%s: an empty action should be the document URL, got %v", body, formActions(info))
		}
	}
	// control: a non-empty relative action is still resolved against <base>; without a <base> an empty action is still the document URL
	info := Extract(base, []byte(`<base href="/sub/"><form action="go"><input name=q></form>`))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/sub/go" {
		t.Errorf("a non-empty action should be resolved against base, got %v", formActions(info))
	}
	info = Extract(base, []byte(`<form><input name=q></form>`))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/dir/page.html?x=1" {
		t.Errorf("without a base an empty action is the document URL, got %v", formActions(info))
	}
}

// formenctype overrides the form's own enctype; a method=dialog form is not registered (it sends no request).
func TestFormEnctypeOverrideAndDialogForm(t *testing.T) {
	info := guardForms(t, `<form method=post action="/up" enctype="application/x-www-form-urlencoded">
		<input name=t><button>Save</button>
		<button formaction="/up2" formenctype="multipart/form-data">Upload</button>
		<button formaction="/up3">Plain</button>
		<button formaction="/up4" formmethod="dialog">Close</button>
	</form>
	<form method="dialog"><input name=ok><button>OK</button></form>
	<form method=" Dialog "><input name=ok2></form>`)
	enc := map[string]string{}
	for _, f := range info.Forms {
		enc[f.Action] = f.Enctype
	}
	if enc["https://ex.com/up"] != "application/x-www-form-urlencoded" {
		t.Errorf("the original form's enctype is unchanged, got %q", enc["https://ex.com/up"])
	}
	if enc["https://ex.com/up2"] != "multipart/form-data" {
		t.Errorf("formenctype should override the variant's enctype, got %q", enc["https://ex.com/up2"])
	}
	if enc["https://ex.com/up3"] != "application/x-www-form-urlencoded" {
		t.Errorf("a variant without formenctype inherits the one on the form, got %q", enc["https://ex.com/up3"])
	}
	if _, has := enc["https://ex.com/up4"]; has {
		t.Error("a formmethod=dialog button sends no request, it should not produce a variant")
	}
	for _, f := range info.Forms {
		if _, has := f.Fields["ok"]; has {
			t.Errorf("a method=dialog form should not be registered: %v", formActions(info))
		}
		if _, has := f.Fields["ok2"]; has {
			t.Errorf("a method=dialog form should not be registered: %v", formActions(info))
		}
	}
	if len(info.Forms) != 4-1 { // /up /up2 /up3
		t.Errorf("there should be only /up and its two variants, got %v", formActions(info))
	}
}

// control: forms with method=GET/POST/default are registered as usual, the dialog verdict does not catch them by mistake.
func TestNonDialogFormsStillRegistered(t *testing.T) {
	info := guardForms(t, `<form><input name=a></form><form method=get><input name=b></form><form method=post><input name=c></form><form method=bogus><input name=d></form>`)
	if len(info.Forms) != 4 {
		t.Errorf("all four forms should be registered, got %v", formActions(info))
	}
}
