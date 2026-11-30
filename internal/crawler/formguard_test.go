package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// This group of tests guards "submitting the form with its default values is a destructive action ->
// do not register it".
//
// The ban on destructive endpoints originally looked only at the action URL; a form's own default fields
// (_method=delete, action=remove_all) and a sole submit button (Sign out / Delete) were not covered by
// it, and under a logged-in scan they would send a real deletion carrying a valid token.
// The direction of a failure is written into the case names: Dropped is what is deliberately no longer
// probed (the loss is limited to forms where "the only thing you can click is Delete"), and Kept is what
// must be preserved exactly as it is (not one bit of coverage may be lost).

func guardForms(t *testing.T, body string) *PageInfo {
	t.Helper()
	base, err := url.Parse("https://ex.com/dir/page.html")
	if err != nil {
		t.Fatal(err)
	}
	return Extract(base, []byte(body))
}

func TestDestructiveFormsDropped(t *testing.T) {
	cases := map[string]string{
		"rails-button_to-delete":     `<form method=post action="/posts/5"><input type=hidden name=_method value=delete><input type=hidden name=authenticity_token value=tok123><input type=submit value=Destroy></form>`,
		"laravel-DELETE-uppercase":   `<form method=post action="/posts/5"><input type=hidden name=_method value="DELETE"><button>Remove</button></form>`,
		"hidden-action-remove_all":   `<form method=post action="/admin/items"><input type=hidden name=action value=remove_all><input name=note></form>`,
		"hidden-op-delete":           `<form method=post action="/x"><input type=hidden name=op value="delete"><input name=note></form>`,
		"hidden-cmd-purge-cache":     `<form method=post action="/x"><input type=hidden name=cmd value="purgeCache"><input name=note></form>`,
		"hidden-do-clear":            `<form method=post action="/x"><input type=hidden name=do value="clear"><input name=n></form>`,
		"only-signout-button":        `<form method=post action="/session"><button>Sign out</button></form>`,
		"only-logout-two-words":      `<form method=post action="/session"><input type=submit value="Log Out"></form>`,
		"only-logoff-word":           `<form method=post action="/session"><input type=submit value="logoff"></form>`,
		"cjk-delete-button":          `<form method=post action="/x"><input type=submit value="删除"></form>`,
		"cjk-logout-button":          `<form method=post action="/x"><button>退出登录</button></form>`,
		"korean-delete-button":       `<form method=post action="/x"><button>삭제</button></form>`,
		"only-cancel-button":         `<form method=post action="/orders/3"><button type=submit>Cancel order</button></form>`,
		"icon-button-aria-delete":    `<form method=post action="/x"><button aria-label="Delete item"><svg></svg></button></form>`,
		"named-delete-button":        `<form method=post action="/x"><button name=btnDelete value=1>OK</button></form>`,
		"image-submit-alt-delete":    `<form method=post action="/x"><input type=image src=/i.png alt="Delete"></form>`,
		"all-submits-destructive":    `<form method=post action="/x"><input type=submit value="Delete"><input type=submit value="Clear all"></form>`,
		"select-default-is-delete":   `<form method=post action="/x"><select name=action><option value=delete>Delete</option><option value=archive>Archive</option></select></form>`,
		"disabled-benign-submit":     `<form method=post action="/x"><button disabled>Save</button><button>Delete</button></form>`,
		"get-form-with-clear-action": `<form method=get action="/list"><input type=hidden name=action value=clear><input name=q></form>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if len(info.Forms) != 0 {
			t.Errorf("%s: submitting with the default values is a destructive action, it should not be registered, got %v", name, formActions(info))
		}
	}
}

// control: these must be preserved exactly as they are. Especially the ones where "the word is only a
// substring" (dropdown / banner) and the ones that "do not submit" (type=button / reset).
func TestBenignFormsKept(t *testing.T) {
	cases := map[string]string{
		"search":                    `<form action="/search"><input name=q><button>Search</button></form>`,
		"comment":                   `<form method=post action="/c"><input name=body><input type=submit value=Post></form>`,
		"put-update":                `<form method=post action="/p/1"><input type=hidden name=_method value=put><input name=t><input type=submit value=Update></form>`,
		"patch-update":              `<form method=post action="/p/1"><input type=hidden name=_method value=PATCH><input name=t></form>`,
		"reset-button":              `<form action="/s"><input name=q><input type=reset value=Reset><input type=submit value=Go></form>`,
		"remove-filter-type-btn":    `<form action="/s"><input name=q><button type=button>Remove filter</button><button>Apply</button></form>`,
		"only-type-button-remove":   `<form action="/s"><input name=q><button type=button>Remove filter</button></form>`,
		"no-submit-js-form":         `<form method=post action="/s"><input name=q></form>`,
		"unnamed-save-and-delete":   `<form method=post action="/e"><input name=title><button>Save</button><button>Delete</button></form>`,
		"action-dropdown-value":     `<form method=post action="/s"><input type=hidden name=action value=dropdown><input name=q></form>`,
		"mode-banner-value":         `<form method=post action="/s"><input type=hidden name=mode value=banner><input name=q></form>`,
		"drop-down-two-words":       `<form method=post action="/s"><input type=hidden name=op value="drop-down"><input name=q></form>`,
		"clearance-word":            `<form method=post action="/s"><input type=hidden name=task value="clearance"><input name=q></form>`,
		"free-text-mentions-delete": `<form method=post action="/s"><textarea name=body>please delete my account</textarea><input name=title value="remove me"><button>Send</button></form>`,
		"non-verb-field-delete":     `<form method=post action="/s"><input type=hidden name=label value=delete><input name=q><button>Go</button></form>`,
		"disabled-delete-and-save":  `<form method=post action="/x"><button disabled>Delete</button><button>Save</button></form>`,
		"plain-submit-no-label":     `<form method=post action="/x"><input name=q><input type=submit></form>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if len(info.Forms) != 1 {
			t.Errorf("%s: a normal form must be kept, got %v", name, formActions(info))
		}
	}
}

// The two named buttons Save + Delete: the browser carries only the one that was clicked. Previously a
// same-named field took the last one, so what was sent was delete.
func TestSaveDeleteSameNamedButtonsKeepSave(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=title value=t>
		<button name=action value=save>Save</button><button name=action value=delete>Delete</button></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("this form should be kept, got %v", formActions(info))
	}
	f := info.Forms[0]
	if f.Fields["action"] != "save" {
		t.Errorf("same-named buttons should take the normal save, got %q", f.Fields["action"])
	}
	n := 0
	for _, name := range f.Order {
		if name == "action" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the submit buttons should leave only one field, got order %v", f.Order)
	}
}

// Save / Delete with different names: the name of the delete button must never be merged into the
// default fields (previously both were carried, so the request had delete=Delete in it as well).
func TestDeleteNamedButtonNotMergedIntoDefaults(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=title value=t>
		<button name=save value=Save>Save</button><button name=delete value=Delete>Delete</button>
		<input type=submit name=btnRemove value="Remove"></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("this form should be kept, got %v", formActions(info))
	}
	f := info.Forms[0]
	for _, bad := range []string{"delete", "btnRemove"} {
		if _, has := f.Fields[bad]; has {
			t.Errorf("the name of destructive button %s should not go into the default fields: %v", bad, f.Order)
		}
	}
	if f.Fields["save"] != "Save" || f.Fields["title"] != "t" {
		t.Errorf("a normal field was lost: %v", f.Fields)
	}
}

// control: two normal buttons with different names, both names are kept (each is a parameter name the
// server will read, and the probing surface must not shrink).
func TestDistinctBenignNamedSubmitsBothKept(t *testing.T) {
	info := guardForms(t, `<form action="/s"><input name=q>
		<button name=search value=1>Search</button><button name=export value=1>Export</button></form>`)
	if len(info.Forms) != 1 {
		t.Fatalf("got %v", formActions(info))
	}
	f := info.Forms[0]
	if _, a := f.Fields["search"]; !a {
		t.Errorf("search was lost: %v", f.Order)
	}
	if _, a := f.Fields["export"]; !a {
		t.Errorf("export was lost: %v", f.Order)
	}
}

// Two normal buttons with the same name: the first one is taken (previously the last one). This only
// aligns with the browser "carrying one at a time" and does not affect the names that are registered.
func TestSameNamedBenignSubmitsFirstWins(t *testing.T) {
	info := guardForms(t, `<form method=post action="/e"><input name=t>
		<button name=do value=preview>Preview</button><button name=do value=publish>Publish</button></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["do"] != "preview" {
		t.Errorf("same-named normal buttons should take the first one, got %v", info.Forms)
	}
}

// formaction variants: when the button label is destructive it is hitting a delete endpoint (the URL
// happens to carry no dangerous word), so no variant is produced; the formaction variants of normal
// buttons are unchanged.
func TestDestructiveLabelFormactionVariantSkipped(t *testing.T) {
	info := guardForms(t, `<form method=post action="/posts/5">
		<input name=title value=t>
		<button>Save</button>
		<button formaction="/posts/5/x1">Delete post</button>
		<button formaction="/posts/5/x2" aria-label="Remove">x</button>
		<button formaction="/posts/5/preview">Preview</button>
	</form>`)
	got := strings.Join(formActions(info), " | ")
	if !hasForm(info, "POST https://ex.com/posts/5") || !hasForm(info, "GET https://ex.com/posts/5/preview") && !hasForm(info, "POST https://ex.com/posts/5/preview") {
		t.Errorf("the normal form and the normal variant must be kept, got %s", got)
	}
	if strings.Contains(got, "/x1") || strings.Contains(got, "/x2") {
		t.Errorf("the formaction of a destructive button should not produce a variant, got %s", got)
	}
}

// When the whole form is dropped, its formaction variants are not generated either.
func TestDroppedFormHasNoVariants(t *testing.T) {
	info := guardForms(t, `<form method=post action="/posts/5">
		<input type=hidden name=_method value=delete>
		<button formaction="/posts/5/other">Go</button>
	</form>`)
	if len(info.Forms) != 0 {
		t.Errorf("a dropped form should not leave any variant behind, got %v", formActions(info))
	}
}

// A radio group takes the one that is checked; when none is selected the last one is taken, as before
// the change (see formfix_test.go);
// an unchecked checkbox still has its name registered as before (the probing surface does not shrink).
func TestChoiceDefaults(t *testing.T) {
	info := guardForms(t, `<form action="/s">
		<input type=radio name=sort value=a><input type=radio name=sort value=b checked><input type=radio name=sort value=c>
		<input type=radio name=size value=s><input type=radio name=size value=m>
		<input type=checkbox name=opt value=1>
		<input type=hidden name=flag value=0><input type=checkbox name=flag value=1>
	</form>`)
	f := info.Forms[0]
	want := map[string]string{"sort": "b", "size": "m", "opt": "1", "flag": "1"}
	for k, v := range want {
		if f.Fields[k] != v {
			t.Errorf("%s should be %q, got %q (fields %v)", k, v, f.Fields[k], f.Fields)
		}
	}
}

// type=button / reset / file do not submit, so their names are not registered; a disabled ordinary field
// is still registered as before (page scripts often enable them just before submitting).
func TestNonSubmittedControlsSkippedDisabledFieldsKept(t *testing.T) {
	info := guardForms(t, `<form method=post action="/s">
		<input type=button name=b1 value=x><input type=reset name=r1><input type=file name=up>
		<button type=button name=b2>x</button>
		<input name=ro readonly value=r><input name=dis disabled value=d>
		<input name=q></form>`)
	f := info.Forms[0]
	for _, bad := range []string{"b1", "r1", "up", "b2"} {
		if _, has := f.Fields[bad]; has {
			t.Errorf("%s does not submit, it should not be registered: %v", bad, f.Order)
		}
	}
	for _, good := range []string{"ro", "dis", "q"} {
		if _, has := f.Fields[good]; !has {
			t.Errorf("%s should be registered (a read-only / disabled field name is still a server parameter): %v", good, f.Order)
		}
	}
}
