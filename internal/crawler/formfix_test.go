package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// this group of tests guards the five fixes added after the form model review (H1):
//  1. the "indices do not line up" case in the parser pointer top-up (a form inside a table + a form that was foster-parented out) has to be blocked by the attribute fingerprint, comparing counts alone is not enough;
//  2. the default values of a select / a radio are identical to before the change, only an explicit selected / checked counts, and an explicit mark must never turn a default value into a deletion;
//  3. destructive words count only as imperatives (Delete / Remove ...), benign forms of the descriptive "Search deleted items" kind must not be dropped;
//  4. when form= points at a form that "cannot be attached to" (one of the caps is exceeded), the control must stay in its enclosing form, it must not end up in neither of them;
//  5. a benign submit button that lands outside the form (brought over by the parser pointer) must not rescue a form whose "only submit of its own is Delete".

// ---------- 1. index misalignment (foster parenting) ----------

// reproduction: <table><form A>..</form><input name=hdr><ul><form B>..</form></ul></table>.
// a ul inside a table is foster-parented in front of the table, so B comes before A in the DOM while the lexical order is A, B -- the form counts are equal and the indices are swapped.
// before the change: A got B's controls and B got A's (the benign /search inherited _method=delete and was dropped, while the delete form gained an extra q field and got probed).
func TestPointerPassSwappedFormsGetNothing(t *testing.T) {
	cases := map[string]string{
		"extract-level": `<table><form action="/del" method=post><input type=hidden name=_method value=delete><input name=x></form><input name=hdr><ul><form action="/search" method=get><input name=q></form></ul></table>`,
		"rails-delete":  `<table><form action=/posts/5/x method=post><input type=hidden name=authenticity_token value=tok><button type=submit>Delete</button></form><input name=hdr><ul><form action=/search method=get><input name=q><button>Search</button></form></ul></table>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if info.DroppedForms != 0 {
			t.Errorf("%s: the benign /search should not be dropped as a delete form (DroppedForms=%d)", name, info.DroppedForms)
		}
		var sawSearch bool
		for _, f := range info.Forms {
			if strings.HasSuffix(f.Action, "/search") {
				sawSearch = true
				for _, bad := range []string{"_method", "authenticity_token", "hdr"} {
					if _, has := f.Fields[bad]; has {
						t.Errorf("%s: /search should not inherit field %s from another form: %v", name, bad, f.Fields)
					}
				}
				continue
			}
			if _, has := f.Fields["q"]; has {
				t.Errorf("%s: %s should not get /search's field q: %v", name, f.Action, f.Fields)
			}
		}
		if !sawSearch {
			t.Errorf("%s: /search must be registered as usual, got %v", name, formActions(info))
		}
	}
}

// control: two table forms whose indices do line up (each with its own attributes) still get their own -- the fingerprint must not block the normal top-up along with the bad case.
func TestPointerPassCorrectOrderStillMerges(t *testing.T) {
	info := guardForms(t, `<table><form action="/a" method=post id=fa><tr><td><input name=a1></td></tr></form><form action="/b" method=get class=b><tr><td><input name=b1></td></tr></form></table>`)
	a, b := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["a1"]; !has {
		t.Errorf("a1 should belong to /a: %v", a)
	}
	if _, has := b["b1"]; !has {
		t.Errorf("b1 should belong to /b: %v", b)
	}
	if _, has := a["b1"]; has {
		t.Errorf("/a should not have b1: %v", a)
	}
	if _, has := b["a1"]; has {
		t.Errorf("/b should not have a1: %v", b)
	}
}

// when the forms on the scan side do not line up one by one with the DOM (simulated here by swapping out the fingerprint of DOM form 0), pointerControls tops up nothing at all.
func TestPointerPassFingerprintMismatchFailsSafe(t *testing.T) {
	body := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	o := newFormOwn(mustParseHTML(t, body), []byte(body))
	if got := o.pointerControls(o.forms[0]); len(got) != 1 {
		t.Fatalf("baseline: z should be topped up, got %v", got)
	}
	o2 := newFormOwn(mustParseHTML(t, body), []byte(body))
	o2.fps[0] = formFingerprint(nil)
	if got := o2.pointerControls(o2.forms[0]); got != nil {
		t.Errorf("nothing should be topped up when the fingerprints do not line up, got %v", got)
	}
}

// the fingerprint is sensitive to attributes: the same markup is word for word identical on both sides, change any one attribute value and it differs.
func TestFormFingerprintSensitiveToAttributes(t *testing.T) {
	mk := func(kv ...string) []html.Attribute {
		var out []html.Attribute
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, html.Attribute{Key: kv[i], Val: kv[i+1]})
		}
		return out
	}
	a := formFingerprint(mk("action", "/a", "method", "post"))
	if a != formFingerprint(mk("action", "/a", "method", "post")) {
		t.Error("the fingerprint of identical attributes must be identical")
	}
	for _, other := range [][]html.Attribute{
		mk("action", "/b", "method", "post"), mk("action", "/a", "method", "get"), mk("action", "/a"), mk("id", "x", "action", "/a", "method", "post"), nil,
	} {
		if formFingerprint(other) == a {
			t.Errorf("with different attributes the fingerprint should not be identical: %v", other)
		}
	}
}

// end-to-end (through a real crawl): on the reproduction page the Delete form (/posts/5/x) must not gain an extra POST injection point, and the benign /search path point is unchanged.
func TestCrawlSwappedFormsNoForeignPostPoint(t *testing.T) {
	index := `<html><body><table><form action="/posts/5/x" method="post"><input type="hidden" name="authenticity_token" value="tok"><button type="submit">Delete</button></form><input name="hdr"><ul><form action="/search" method="get"><input name="q"><button>Search</button></form></ul></table></body></html>`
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
	if strings.Contains(keys, "POST /posts/5/x") {
		t.Errorf("the Delete form should not gain an extra POST injection point:\n%s", keys)
	}
	if !strings.Contains(keys, "GET /search ") {
		t.Errorf("the benign /search must register its injection point as before:\n%s", keys)
	}
}

// ---------- 2. default values of a select / a radio ----------

type optSpec struct {
	hasValue bool
	value    string
	text     string
}

func (o optSpec) html() string {
	if o.hasValue {
		return fmt.Sprintf(`<option value=%q>%s</option>`, o.value, o.text)
	}
	return fmt.Sprintf(`<option>%s</option>`, o.text)
}

// refFirstOption is the logic of firstOption from before the change (a reference implementation): the first option with a non-empty value, or with non-empty text; when there is neither, it falls back to rscan.
func refFirstOption(opts []optSpec) string {
	for _, o := range opts {
		if o.hasValue && o.value != "" {
			return o.value
		}
		if s := strings.TrimSpace(o.text); s != "" {
			return s
		}
	}
	return "rscan"
}

func findFirst(n *html.Node, tag string) *html.Node {
	if n.Type == html.ElementNode && n.Data == tag {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if r := findFirst(c, tag); r != nil {
			return r
		}
	}
	return nil
}

// for a select without selected, the default value is identical to before the change case by case (including a placeholder option with value="": its text is taken, it is not skipped).
// exhaustive over 1~4 options, six spellings per option.
func TestSelectDefaultWithoutSelectedMatchesBase(t *testing.T) {
	kinds := []optSpec{
		{true, "", "Choose"}, {true, "", "  "}, {true, "v1", "L1"}, {false, "", "Alpha"}, {false, "", " "}, {true, "delete", "Delete"},
	}
	n := 0
	var rec func(prefix []optSpec, depth int)
	rec = func(prefix []optSpec, depth int) {
		if len(prefix) > 0 {
			var b strings.Builder
			for _, o := range prefix {
				b.WriteString(o.html())
			}
			node := findFirst(mustParseHTML(t, `<select name=s>`+b.String()+`</select>`), "select")
			if got, want := selectDefault(node), refFirstOption(prefix); got != want {
				t.Errorf("%s: the default value should be identical to before the change %q, got %q", b.String(), want, got)
			}
			n++
		}
		if depth == 0 {
			return
		}
		for _, k := range kinds {
			rec(append(append([]optSpec(nil), prefix...), k), depth-1)
		}
	}
	rec(nil, 4)
	if n < 1000 {
		t.Fatalf("the exhaustive count is wrong: %d", n)
	}
}

// reproduction (reviewer): a select whose action field name is not in verbFieldNames, with delete right after the placeholder option.
// before the change (H1 skipped the placeholder option): the default became delete, the form was not dropped, and reconnaissance would POST bulk_action=delete.
func TestSelectDefaultNamedBulkActionKeepsBaseValue(t *testing.T) {
	for _, c := range []struct{ name, sel, want string }{
		{"bulk_action", `<select name=bulk_action><option value="">Choose an action</option><option value=delete>Delete</option><option value=archive>Archive</option></select>`, "Choose an action"},
		{"bulk", `<select name=bulk><option value="">Choose</option><option value=delete>Delete</option></select>`, "Choose"},
		{"batch", `<select name=batch><option value="">-</option><option value=remove_all>x</option></select>`, "-"},
	} {
		info := guardForms(t, `<form method=post action="/bulk">`+c.sel+`<input name=note><input type=submit value=Apply></form>`)
		if len(info.Forms) != 1 {
			t.Fatalf("%s: the form should be registered as usual, got %v", c.name, formActions(info))
		}
		got := info.Forms[0].Fields[c.name]
		if got != c.want {
			t.Errorf("%s: the default value should be identical to before the change %q, got %q", c.name, c.want, got)
		}
		if destructiveText(got) {
			t.Errorf("%s: the default value should not be destructive: %q", c.name, got)
		}
	}
}

// only an explicit selected changes the default value; but when selected lands on a destructive option, or the value is written out as an empty string, it falls back to the first option (the same as before the change).
func TestSelectExplicitSelectedRules(t *testing.T) {
	cases := []struct{ name, html, want string }{
		{"selected-wins", `<option value="">pick</option><option value=a>a</option><option value=b selected>b</option>`, "b"},
		{"selected-in-optgroup", `<optgroup label=g><option value=a>a</option><option value=b selected>b</option></optgroup>`, "b"},
		{"first-selected-wins-in-multiple", `<option value=a>a</option><option value=b selected>b</option><option value=c selected>c</option>`, "b"},
		{"selected-without-value-uses-text", `<option value=a>a</option><option selected>Beta</option>`, "Beta"},
		{"selected-empty-value-falls-back-to-first", `<option value="" selected>Choose</option><option value=a>a</option>`, "Choose"},
		{"selected-empty-value-after-real-option", `<option value=a>a</option><option value="" selected>Choose</option>`, "a"},
		{"selected-delete-value-ignored", `<option value=view>View</option><option value=delete selected>Remove</option>`, "view"},
		{"selected-delete-label-ignored", `<option value=1>Keep</option><option value=7 selected>Delete all</option>`, "1"},
		{"selected-cjk-delete-ignored", `<option value=1>保留</option><option value=7 selected>删除全部</option>`, "1"},
		{"selected-benign-after-delete-first", `<option value=delete>Delete</option><option value=keep selected>Keep</option>`, "keep"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action="/f"><select name=s>`+c.html+`</select></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["s"] != c.want {
			t.Errorf("%s: the select default should be %q, got %v", c.name, c.want, info.Forms)
		}
	}
}

// when nothing in a radio group is selected the last one is taken, the same as before the change (no flipping): [delete, keep] still defaults to keep, and the mirror [keep, delete] still defaults to delete.
// exhaustive over 1~4 radios, values a / delete / b, none of them checked.
func TestRadioGroupWithoutCheckedMatchesBase(t *testing.T) {
	vals := []string{"a", "delete", "b"}
	n := 0
	var rec func(prefix []string, depth int)
	rec = func(prefix []string, depth int) {
		if len(prefix) > 0 {
			var b strings.Builder
			for _, v := range prefix {
				fmt.Fprintf(&b, `<input type=radio name=pick value=%s>`, v)
			}
			// the group name is pick (not in the verb field table), so only the default value is tested and the "the field says delete" drop is not triggered
			info := guardForms(t, `<form action="/f">`+b.String()+`<input name=q></form>`)
			want := prefix[len(prefix)-1]
			if len(info.Forms) != 1 || info.Forms[0].Fields["pick"] != want {
				t.Errorf("%s: a radio group without checked should default to the last one %q, got %v", b.String(), want, info.Forms)
			}
			n++
		}
		if depth == 0 {
			return
		}
		for _, v := range vals {
			rec(append(append([]string(nil), prefix...), v), depth-1)
		}
	}
	rec(nil, 4)
	if n < 100 {
		t.Fatalf("the exhaustive count is wrong: %d", n)
	}
}

func TestRadioExplicitCheckedRules(t *testing.T) {
	cases := []struct{ name, html, want string }{
		{"checked-wins", `<input type=radio name=pick value=a><input type=radio name=pick value=b checked><input type=radio name=pick value=c>`, "b"},
		{"first-checked-wins", `<input type=radio name=pick value=a checked><input type=radio name=pick value=b checked>`, "a"},
		{"checked-delete-ignored-keep-last", `<input type=radio name=pick value=delete checked><input type=radio name=pick value=keep>`, "keep"},
		{"delete-then-keep-no-checked", `<input type=radio name=pick value=delete><input type=radio name=pick value=keep>`, "keep"},
		{"checked-benign-after-delete", `<input type=radio name=pick value=delete><input type=radio name=pick value=keep checked>`, "keep"},
		{"checkbox-checked", `<input type=checkbox name=pick value=1><input type=checkbox name=pick value=2 checked>`, "2"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action="/f">`+c.html+`<input name=q></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["pick"] != c.want {
			t.Errorf("%s: the default should be %q, got %v", c.name, c.want, info.Forms)
		}
	}
	// a radio group with an action field name: when nothing is selected the last one is taken (the same as before the change); if the last one is destructive the whole form is dropped by the "the field says delete" rule and not probed
	info := guardForms(t, `<form method=post action="/f"><input type=radio name=action value=view><input type=radio name=action value=delete><input name=q></form>`)
	if len(info.Forms) != 0 || info.DroppedForms != 1 {
		t.Errorf("the action radio group defaults to delete, the form should be dropped, got %v dropped=%d", formActions(info), info.DroppedForms)
	}
	info = guardForms(t, `<form method=post action="/f"><input type=radio name=action value=delete checked><input type=radio name=action value=view><input name=q></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["action"] != "view" {
		t.Errorf("checked landing on delete does not count, the form should be kept and view taken, got %v", info.Forms)
	}
}

// ---------- 3. destructive words: only imperatives count ----------

func TestSubmitLabelBenignVersusDestructive(t *testing.T) {
	benign := []string{
		"Search deleted items", "Show cancelled orders", "Show canceled orders", "Drop us a line", "Price drops",
		"Search removed posts", "Clearing house", "Cleared", "Deleted posts", "Removing duplicates", "Search", "Drop down",
		"Drop me a note", "Drop a line", "Archive", "Go",
		// H1G: everyday words that contain a destructive word as a substring / noun plurals (see formfix2_test.go)
		"刊登出租", "刊登出售", "获取消息", "已取消订单", "Shop wipes",
	}
	for _, l := range benign {
		info := guardForms(t, `<form action=/s method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("the form with the benign label %q must be kept, got %v", l, formActions(info))
		}
	}
	destructive := []string{
		"Delete", "Remove", "Destroy", "Sign out", "Log out", "Cancel", "Clear", "Clear all", "Purge cache", "Drop table", "Drop database",
		"Drop", "Remove all", "Wipe", "Uninstall", "Deactivate", "Revoke", "Cancel order",
		"删除", "移除", "注销", "退出登录", "取消订单",
		"刪除", "登出", "註銷", "削除", "ログアウト", "삭제", "로그아웃", "취소", "Löschen", "löschen", "Supprimer", "SUPPRIMER",
	}
	for _, l := range destructive {
		info := guardForms(t, `<form action=/s method=post><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("the only submit button carries the destructive label %q, the form should be dropped, got %v", l, formActions(info))
		}
	}
}

// title / aria-label are consulted only when there is no visible text: a Search button with visible text, with a clear tucked into its tooltip, does not count as destructive;
// an icon button (no text, or only one glyph) relies on them to be recognised as a Delete.
func TestTitleAriaConsultedOnlyWithoutVisibleLabel(t *testing.T) {
	kept := []string{
		`<input type=submit value=Search title="Search or clear filters">`,
		`<button aria-label="Delete this view">Go now</button>`,
		`<button title="Remove filters">Apply</button>`,
		`<input type=image src=/i.png alt="Search" title="Clear">`,
	}
	for _, b := range kept {
		info := guardForms(t, `<form action=/s method=get><input name=q>`+b+`</form>`)
		if len(info.Forms) != 1 {
			t.Errorf("%s: there is visible text, a word in title / aria should not drop the form, got %v", b, formActions(info))
		}
	}
	dropped := []string{
		`<button aria-label="Delete item"><svg></svg></button>`,
		`<button title="Delete"><i class=ico></i></button>`,
		`<button aria-label="Remove">×</button>`,
		`<button aria-label="Remove">x</button>`,
		`<button value="Go now" aria-label="Delete"><i class=ico></i></button>`, // a button's value is not shown in the interface
		`<input type=submit title="Delete">`,
		`<input type=image src=/i.png title="Sign out">`,
	}
	for _, b := range dropped {
		info := guardForms(t, `<form action=/s method=post>`+b+`</form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%s: an icon button is recognised as destructive through title / aria, it should be dropped, got %v", b, formActions(info))
		}
	}
}

// values of an action field: descriptive ones (hide_cancelled / show_deleted) do not count, imperative ones (cancel_order / removeall) do.
func TestVerbFieldValuesImperativeOnly(t *testing.T) {
	kept := []string{"hide_cancelled", "show_deleted", "removed", "deleted", "cancelled", "dropdown", "include_removed_items"}
	for _, v := range kept {
		info := guardForms(t, `<form action=/e method=post><input type=hidden name=mode value=`+v+`><input name=q><button>Go</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("mode=%s is descriptive, the form must be kept, got %v", v, formActions(info))
		}
	}
	for _, v := range []string{"cancel_order", "removeall", "deleteall", "purgeCache", "delete", "remove_all", "clear", "drop_table"} {
		info := guardForms(t, `<form action=/e method=post><input type=hidden name=mode value=`+v+`><input name=q></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("mode=%s is destructive, it should be dropped, got %v", v, formActions(info))
		}
	}
}

// ---------- 4. form= and the various caps ----------

func manyForms(n int, extraInFirst string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `<form id=f%d action="/f%d" method=post><input name=own%d>`, i, i, i)
		if i == 0 {
			b.WriteString(extraInFirst)
		}
		b.WriteString(`</form>`)
	}
	return b.String()
}

// when the target form is beyond maxFormsPerPage it cannot be attached to, and the control must stay in its enclosing form (before the change it ended up in neither); one that is not beyond the cap is moved as usual.
func TestFormAttrBeyondFormsPerPageStaysInEnclosingForm(t *testing.T) {
	info := guardForms(t, manyForms(maxFormsPerPage+10, fmt.Sprintf(`<input name=moves form=f%d><input name=stays form=f%d>`, maxFormsPerPage-1, maxFormsPerPage)))
	f0 := fieldsOf(info, "https://ex.com/f0")
	last := fieldsOf(info, fmt.Sprintf("https://ex.com/f%d", maxFormsPerPage-1))
	beyond := fieldsOf(info, fmt.Sprintf("https://ex.com/f%d", maxFormsPerPage))
	if _, has := f0["moves"]; has {
		t.Errorf("the target is within the cap, moves should be moved away: %v", f0)
	}
	if _, has := last["moves"]; !has {
		t.Errorf("moves should belong to form number %d: %v", maxFormsPerPage, last)
	}
	if _, has := f0["stays"]; !has {
		t.Errorf("the target is beyond maxFormsPerPage and cannot be attached to, stays must remain in its enclosing form: %v", f0)
	}
	if _, has := beyond["stays"]; has {
		t.Errorf("a form beyond the cap does not accept controls topped up into it: %v", beyond)
	}
}

// the part of the page-wide form= controls that goes over maxFormAttrControls cannot be attached and stays in the enclosing form; the ones before it are moved as usual.
func TestFormAttrBeyondPageCapStaysInEnclosingForm(t *testing.T) {
	const targets = 50
	total := maxFormAttrControls + 8
	var b strings.Builder
	b.WriteString(`<form id=src action="/src" method=post>`)
	for i := 0; i < total; i++ {
		fmt.Fprintf(&b, `<input name=c%d form=t%d>`, i, i%targets)
	}
	b.WriteString(`</form>`)
	for i := 0; i < targets; i++ {
		fmt.Fprintf(&b, `<form id=t%d action="/t%d" method=post></form>`, i, i)
	}
	info := guardForms(t, b.String())
	src := fieldsOf(info, "https://ex.com/src")
	for _, i := range []int{0, 1, maxFormAttrControls - 1} {
		name := fmt.Sprintf("c%d", i)
		if _, has := src[name]; has {
			t.Errorf("%s is within the page-wide cap and should be moved to the target form: it is still in src", name)
		}
		if _, has := fieldsOf(info, fmt.Sprintf("https://ex.com/t%d", i%targets))[name]; !has {
			t.Errorf("%s should appear in target form t%d", name, i%targets)
		}
	}
	for i := maxFormAttrControls; i < total; i++ {
		name := fmt.Sprintf("c%d", i)
		if _, has := src[name]; !has {
			t.Errorf("%s is beyond the page-wide form= cap and cannot be attached, it must stay in its enclosing form", name)
		}
		if _, has := fieldsOf(info, fmt.Sprintf("https://ex.com/t%d", i%targets))[name]; has {
			t.Errorf("%s should not appear in the target form", name)
		}
	}
}

// when the target form is already full with maxFieldsPerForm of them, the extra controls stay in the enclosing form.
func TestFormAttrBeyondPerFormCapStaysInEnclosingForm(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=src action="/src" method=post>`)
	for i := 0; i < maxFieldsPerForm+6; i++ {
		fmt.Fprintf(&b, `<input name=c%d form=tgt>`, i)
	}
	b.WriteString(`</form><form id=tgt action="/tgt" method=post></form>`)
	info := guardForms(t, b.String())
	src, tgt := fieldsOf(info, "https://ex.com/src"), fieldsOf(info, "https://ex.com/tgt")
	if len(tgt) != maxFieldsPerForm {
		t.Errorf("the target should be exactly full at %d, got %d", maxFieldsPerForm, len(tgt))
	}
	for i := 0; i < maxFieldsPerForm+6; i++ {
		name := fmt.Sprintf("c%d", i)
		_, inSrc := src[name]
		_, inTgt := tgt[name]
		if inSrc == inTgt {
			t.Errorf("%s must be in exactly one form (src=%v tgt=%v)", name, inSrc, inTgt)
		}
		if i < maxFieldsPerForm && !inTgt {
			t.Errorf("%s is within the target's slots and should be moved over", name)
		}
	}
}

// the boundary of the pointer top-up: exactly formIndexCap forms are topped up as usual, one more and nothing is topped up; it only serves the first maxFormsPerPage forms.
func TestPointerPassFormCountBoundaries(t *testing.T) {
	tbl := `<table><form action="/p" method=post><tr><td><input name=z></td></tr></form></table>`
	// mk builds nSimple plain forms, with the table form inserted before plain form number tableAt (so its own index is tableAt)
	mk := func(nSimple int, tableAt int) string {
		var b strings.Builder
		for i := 0; i < nSimple; i++ {
			if i == tableAt {
				b.WriteString(tbl)
			}
			fmt.Fprintf(&b, `<form id=s%d action="/s%d"><input name=q></form>`, i, i)
		}
		if tableAt >= nSimple {
			b.WriteString(tbl)
		}
		return b.String()
	}
	hasZ := func(body string) bool {
		_, has := fieldsOf(guardForms(t, body), "https://ex.com/p")["z"]
		return has
	}
	if !hasZ(mk(formIndexCap-1, 0)) { // formIndexCap forms in all
		t.Error("with exactly formIndexCap forms the top-up should happen as usual")
	}
	if hasZ(mk(formIndexCap, 0)) { // formIndexCap+1 in all
		t.Error("beyond formIndexCap forms no pointer top-up is done")
	}
	if !hasZ(mk(maxFormsPerPage-1, maxFormsPerPage-1)) { // the table form index is maxFormsPerPage-1
		t.Error("a form whose index is within maxFormsPerPage should be topped up")
	}
	if hasZ(mk(maxFormsPerPage, maxFormsPerPage)) { // index maxFormsPerPage
		t.Error("a form whose index reaches maxFormsPerPage is not topped up")
	}
}

// ---------- 5. a benign submit button that lands outside does not "rescue" a delete form that already has a submit of its own ----------

func TestPointerOwnedBenignSubmitDoesNotRescueDeleteForm(t *testing.T) {
	// the form's only submit of its own is Delete, the Search submit that lands in the div after it was brought over by the parser pointer and does not count
	info := guardForms(t, `<div><form action=/posts/5 method=post><button>Delete</button></div><div><input name=search><input type=submit value=Search></div>`)
	if len(info.Forms) != 0 || info.DroppedForms != 1 {
		t.Errorf("the Search outside should not rescue the Delete form, got %v dropped=%d", formActions(info), info.DroppedForms)
	}
	// control: in a table layout there is only the benign submit outside and the form has no submit of its own -- it is kept as usual and its fields are topped up
	info = guardForms(t, `<table><form action=/c method=post><tr><td><input name=z></td><td><input type=submit value=Search></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["z"] == "" {
		t.Errorf("a form whose only benign submit came back through the pointer must be kept, got %v", info.Forms)
	}
	// control: in a table layout the form has no submit of its own and all the buttons came back through the pointer (a shopping cart's Update + Remove) -- they are this form's buttons, and the benign one rescues it as usual
	info = guardForms(t, `<table><form action=/cart method=post><tr><td><input name=qty value=1></td><td><input type=submit value=Update></td><td><input type=submit name=rm value=Remove></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["qty"] == "" {
		t.Errorf("in a table layout the form with Update + Remove must be kept, got %v", info.Forms)
	}
	if _, has := info.Forms[0].Fields["rm"]; has {
		t.Errorf("the name of the Remove button is not merged into the default fields: %v", info.Forms[0].Fields)
	}
	// control: a destructive button outside still weighs in -- a form whose own submit is only the benign Save is unaffected, but one with no submit of its own and only a Remove outside is dropped
	info = guardForms(t, `<table><form action=/cart method=post><tr><td><input name=qty value=1></td><td><input type=submit value=Remove></td></tr></form></table>`)
	if len(info.Forms) != 0 {
		t.Errorf("a form whose only submit is a Remove that came back through the pointer should be dropped, got %v", formActions(info))
	}
	// control: there is a benign submit among the form's own descendants -- it still rescues the Delete
	info = guardForms(t, `<form action=/posts/5 method=post><input name=t><button>Save</button><button>Delete</button></form>`)
	if len(info.Forms) != 1 {
		t.Errorf("the form's own Save submit should keep the form, got %v", formActions(info))
	}
	// control: a benign button pointed here by form= counts just the same (explicitly assigned to it)
	info = guardForms(t, `<form id=F action=/posts/5 method=post><input name=t><button>Delete</button></form><button form=F>Save</button>`)
	if len(info.Forms) != 1 {
		t.Errorf("a Save pointed here by form= should keep the form, got %v", formActions(info))
	}
}
