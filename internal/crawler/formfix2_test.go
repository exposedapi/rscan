package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// this group of tests guards the five items added after the H1F re-review (REVIEW #2):
//  1. short CJK destructive words are matched as substrings, so they go off by mistake inside everyday words (the 登出 inside 刊登出租, the 取消 inside 获取消息 ...) --
//     a benign "advertise a rental" form being dropped as a log out is a worse under-scan than before the change, so each one has to be blocked, while a real 登出 / 取消 must still be dropped;
//  2. when the target form that form= moves a descendant control into is already full with its own fields, the control must not end up in neither of them (before the change it stayed in its enclosing form);
//  3. the plural (s) is only expanded for verbs that cannot be ambiguous: the wipes in "Shop wipes" is a noun, not "wipe";
//  4. the 7 assertion gaps found by mutation review;
//  5. when nothing in a radio group is selected the last one is taken (the line taken before the change), pinned down, not changed.

// ---------- 1. everyday uses of CJK words ----------

// the label carries a destructive word as a substring, but the sentence as a whole says something else (发布 "publish" / 获取 "fetch" / 备注 "note" / 暂停用餐 "pause dining" / 制作 "produce" ...) or describes something that has already happened (已取消 "cancelled").
// this label is the only submit button these forms have, so a misjudgement drops the whole form.
func TestCJKBenignLabelsKept(t *testing.T) {
	benign := []string{
		// 登出 ("log out"): 刊登出租 / 刊登出售 / 刊登出來 (advertise a property / goods) are the most common submit buttons on classified-ad sites
		"刊登出租", "刊登出售", "刊登出來", "刊登出来", "刊登出版廣告", "刊登出去", "免費登出租屋資訊", "登出售二手", "登出讓", "登出让", "登出賣", "登出卖",
		// 取消 ("cancel"): 获取消息 / 领取消费券 / 采取消极态度 / 吸取消化 / 提取消耗 all contain the two characters "取消"
		"获取消息", "領取消費券", "采取消极", "吸取消化", "提取消耗", "获取消毒液", "争取消防",
		// 注销 ("deregister"): 备注销售 / 备注销量; 停用 ("deactivate"): 停用词 / 暂停用餐; 作废 ("void"): 制作废料 / 工作废水
		"备注销售价", "备注销量", "停用词表", "暂停用餐", "制作废料", "工作废水", "创作废稿",
		// a descriptive state (已 / 被 / 未 + verb) is not an imperative, the same idea as the English "Search deleted items"
		"已取消订单", "查看已删除的帖子", "已注销账号", "被删除的评论", "未取消", "已停用", "削除済み", "삭제된 글", "취소된 주문",
	}
	for _, l := range benign {
		if destructiveText(l) {
			t.Errorf("%q is not destructive, destructiveText got it wrong", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=title><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("the form with the benign CJK label %q must be kept, got %v dropped=%d", l, formActions(info), info.DroppedForms)
		}
	}
	// the same batch of words put into the value of an action field behaves the same way (verbFieldNames goes through the same destructiveText)
	info := guardForms(t, `<form action=/s method=post><input type=hidden name=mode value="已取消订单"><input name=q><button>Go</button></form>`)
	if len(info.Forms) != 1 {
		t.Errorf("mode=已取消订单 is descriptive, the form must be kept, got %v", formActions(info))
	}
}

// control: not one real 登出 / 取消 / 删除 spelling may be missed (including combinations right next to a benign word: 删除已取消的订单 is still a deletion).
func TestCJKDestructiveLabelsStillDropped(t *testing.T) {
	destructive := []string{
		"登出", "登出帳號", "登出系統", "登出账号", "请登出", "登出現有裝置", "确认登出", "退出登录", "安全退出登录",
		"取消", "取消订单", "取消订阅", "取消自动续费", "取消预约", "取消关注", "撤销并取消",
		"删除", "删除已取消的订单", "刪除已選取的項目", "移除", "清空", "清空购物车", "清除", "注销", "注销账号", "卸载", "停用", "停用账号", "销毁", "作废", "单据作废", "操作作废",
		"削除", "ログアウト", "삭제", "로그아웃", "취소", "註銷", "刪除",
		// a benign word side by side with a real deletion: once the benign part has been stripped, the destructive word that is left must still be recognised
		"刊登出租 登出", "获取消息 取消", "已取消 删除",
	}
	for _, l := range destructive {
		if !destructiveText(l) {
			t.Errorf("%q is destructive, destructiveText missed it", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=title><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("the only submit button carries the destructive CJK label %q, the form should be dropped, got %v", l, formActions(info))
		}
	}
}

// ---------- 2. the form= target is already full with its own fields ----------

// reproduction (reviewer): the target B has 64 fields of its own, and special inside the enclosing form A is written with form=B.
// before the change: special was moved out of A and then skipped while being topped up into B because B was already full -- it ended up in neither. Before the change (BASE) it stayed in A.
func TestFormAttrDescendantStaysWhenTargetAlreadyFull(t *testing.T) {
	build := func(nOwn int) string {
		var b strings.Builder
		b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=special form=B></form>`)
		b.WriteString(`<form id=B action="/b" method=post>`)
		for i := 0; i < nOwn; i++ {
			fmt.Fprintf(&b, `<input name=own%d>`, i)
		}
		b.WriteString(`</form>`)
		return b.String()
	}
	// the target has exactly maxFieldsPerForm fields of its own: there is no room, special stays in A
	info := guardForms(t, build(maxFieldsPerForm))
	a, bb := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["special"]; !has {
		t.Errorf("B is full and has no room, special must stay in A (the BASE behaviour): A=%v", a)
	}
	if len(bb) != maxFieldsPerForm {
		t.Errorf("not one of B's own %d descendant fields is cut, got %d", maxFieldsPerForm, len(bb))
	}
	if _, has := bb["special"]; has {
		t.Errorf("B is full, special should not appear in B")
	}
	// control: one field of its own fewer, so there is room -- it is moved as usual (this rule must not block the form= support from H1F)
	info = guardForms(t, build(maxFieldsPerForm-1))
	a, bb = fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := bb["special"]; !has {
		t.Errorf("B still has one slot, special should move to B: B has %d fields", len(bb))
	}
	if _, has := a["special"]; has {
		t.Errorf("special has moved to B, it should no longer be in A: %v", a)
	}
	if _, has := a["keep"]; !has {
		t.Errorf("A's own keep must not be lost: %v", a)
	}
}

// boundary: the target has 62 fields of its own and the enclosing form has three descendants written with form=B -- the first two fit in (62+0, 62+1 < 64), the third (62+2) does not and stays in A.
// every control must appear in exactly one form (it must not end up in neither, nor in both).
func TestFormAttrDescendantsFillTargetThenStay(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=m1 form=B><input name=m2 form=B><input name=m3 form=B></form>`)
	b.WriteString(`<form id=B action="/b" method=post>`)
	for i := 0; i < maxFieldsPerForm-2; i++ {
		fmt.Fprintf(&b, `<input name=own%d>`, i)
	}
	b.WriteString(`</form>`)
	info := guardForms(t, b.String())
	a, bb := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	for _, n := range []string{"m1", "m2", "m3"} {
		_, inA := a[n]
		_, inB := bb[n]
		if inA == inB {
			t.Errorf("%s must be in exactly one form (A=%v B=%v)", n, inA, inB)
		}
	}
	if _, has := bb["m1"]; !has {
		t.Errorf("m1 fits into B")
	}
	if _, has := bb["m2"]; !has {
		t.Errorf("m2 fits into B")
	}
	if _, has := a["m3"]; !has {
		t.Errorf("m3 does not fit, it should stay in A: A=%v", a)
	}
	if len(bb) != maxFieldsPerForm {
		t.Errorf("B should have exactly %d fields, got %d", maxFieldsPerForm, len(bb))
	}
}

// the target form's own "field count" is counted by distinct names (a radio / checkbox group sharing one name takes only one slot): 70 radios with the same name + 1 other is far from the cap, so special is moved as usual.
func TestFormAttrTargetOwnCountIsDistinctNames(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<form id=A action="/a" method=post><input name=keep><input name=special form=B></form>`)
	b.WriteString(`<form id=B action="/b" method=post><input name=other>`)
	for i := 0; i < maxFieldsPerForm+6; i++ {
		fmt.Fprintf(&b, `<input type=radio name=grp value=v%d>`, i)
	}
	b.WriteString(`</form>`)
	info := guardForms(t, b.String())
	if _, has := fieldsOf(info, "https://ex.com/b")["special"]; !has {
		t.Errorf("a radio group sharing one name takes only one slot, special should move to B: %v", fieldsOf(info, "https://ex.com/b"))
	}
	if _, has := fieldsOf(info, "https://ex.com/a")["special"]; has {
		t.Errorf("special has moved to B, it should no longer be in A")
	}
}

// a control that belongs to no form (an orphan) written with form=B: when the target is full it cannot be topped up -- it is absent, just as before the change (which did not honour form= at all), but not one of B's own fields moves.
func TestFormAttrOrphanIntoFullTargetChangesNothing(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<input name=orph form=B><form id=B action="/b" method=post>`)
	for i := 0; i < maxFieldsPerForm; i++ {
		fmt.Fprintf(&b, `<input name=own%d>`, i)
	}
	b.WriteString(`</form>`)
	bb := fieldsOf(guardForms(t, b.String()), "https://ex.com/b")
	if len(bb) != maxFieldsPerForm {
		t.Errorf("B should have exactly %d fields of its own, got %d", maxFieldsPerForm, len(bb))
	}
	if _, has := bb["orph"]; has {
		t.Errorf("B is full, orph cannot be topped up into it")
	}
}

// ---------- 3. the plural is only for verbs that cannot be ambiguous ----------

// wipes / baby wipes are nouns (wet wipes), "Shop wipes" is a benign product search button; the imperative Wipe is still destructive.
func TestPluralOnlyForUnambiguousVerbs(t *testing.T) {
	benign := []string{"Shop wipes", "Baby wipes", "Wipes", "wipes_category", "Clearing house", "Buy wipes online"}
	for _, l := range benign {
		if destructiveText(l) {
			t.Errorf("the wipes in %q is a noun, it should not be classed destructive", l)
		}
		info := guardForms(t, `<form action=/shop method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("the form with the benign label %q must be kept, got %v", l, formActions(info))
		}
	}
	destructive := []string{
		"Wipe", "Wipe data", "Wipe all", "Clear", "Clear cache", "Purge", "Purge cache",
		// the third person (of an unambiguous verb) is still destructive
		"Deletes", "Removes", "Destroys", "Erases", "Cancels", "Revokes", "Terminates", "Uninstalls", "Deactivates", "Unsubscribes",
	}
	for _, l := range destructive {
		if !destructiveText(l) {
			t.Errorf("%q should be classed destructive", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("the only submit button carries the destructive label %q, the form should be dropped, got %v", l, formActions(info))
		}
	}
}

// ---------- 4. assertion gaps found by mutation review ----------

// (1) the selected option has a destructive value but benign text ("Archive"): it must not be picked as the default value (looking at the text alone would miss it).
func TestSelectSelectedDeleteValueWithBenignTextIgnored(t *testing.T) {
	cases := []struct{ name, opts, want string }{
		{"value-delete-text-benign", `<option value=keep>Keep</option><option value=delete selected>Archive</option>`, "keep"},
		{"value-remove_all-text-benign", `<option value=a>Alpha</option><option value=remove_all selected>Archive</option>`, "a"},
		{"text-delete-value-benign", `<option value=keep>Keep</option><option value=arch selected>Delete all</option>`, "keep"},
		{"control-benign-selected-wins", `<option value=keep>Keep</option><option value=arch selected>Archive</option>`, "arch"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action="/f" method=post><select name=pick>`+c.opts+`</select><input name=q></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["pick"] != c.want {
			t.Errorf("%s: the default should be %q, got %v", c.name, c.want, info.Forms)
		}
	}
}

// (2) a progressive / past form (Destroying / Uninstalling ...) is descriptive, not an imperative.
func TestParticipleLabelsAreBenign(t *testing.T) {
	for _, l := range []string{"Destroying", "Uninstalling", "Destroyed", "Uninstalled", "Deactivating", "Revoked", "Terminating", "Purging", "Erased"} {
		if destructiveText(l) {
			t.Errorf("%q is descriptive, it should not be classed destructive", l)
		}
		info := guardForms(t, `<form action=/s method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("the form with %q must be kept, got %v", l, formActions(info))
		}
	}
	for _, l := range []string{"Destroy", "Uninstall", "Deactivate"} {
		if !destructiveText(l) {
			t.Errorf("control: %q is an imperative, it should be classed destructive", l)
		}
	}
}

// (3) the length boundary of the visible text: two characters (OK / Go) already count as "a visible label", and a Delete in title / aria-label is then no longer consulted.
// only one character (× / x) is an icon glyph, which has to rely on title / aria-label.
func TestTwoCharVisibleLabelBeatsDestructiveTitle(t *testing.T) {
	kept := []string{
		`<button title="Delete">OK</button>`,
		`<button aria-label="Remove">Go</button>`,
		`<input type=submit value="OK" title="Delete">`,
		`<input type=image src=/i.png alt="Go" title="Sign out">`,
		`<button title="Delete">好的</button>`,
	}
	for _, b := range kept {
		info := guardForms(t, `<form action=/s method=post><input name=q>`+b+`</form>`)
		if len(info.Forms) != 1 {
			t.Errorf("%s: two characters are already a visible label, title / aria should not drop the form, got %v", b, formActions(info))
		}
	}
	dropped := []string{
		`<button title="Delete">x</button>`,
		`<button aria-label="Remove">×</button>`,
		`<button title="Delete"> </button>`,
		`<button title="Delete">删</button>`,
	}
	for _, b := range dropped {
		info := guardForms(t, `<form action=/s method=post><input name=q>`+b+`</form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%s: a single-character / empty label is an icon button, destructive is recognised through title, it should be dropped, got %v", b, formActions(info))
		}
	}
}

// (5) only a Drop followed by the object being deleted counts: Drop all / Drop everything / Drop data ...
func TestDropObjectsAreDestructive(t *testing.T) {
	for _, l := range []string{"Drop all", "Drop everything", "Drop data", "Drop cache", "Drop account", "Drop users", "Drop records", "Drop index", "Drop schema"} {
		if !destructiveText(l) {
			t.Errorf("%q should be classed destructive", l)
		}
		info := guardForms(t, `<form action=/s method=post><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%q is the only submit button, the form should be dropped, got %v", l, formActions(info))
		}
	}
	for _, l := range []string{"Drop us a line", "Drop down", "Drop it", "Drop by", "Price drops"} {
		if destructiveText(l) {
			t.Errorf("control: %q is not destructive", l)
		}
	}
}

// (6) only the first maxSubmitLabel bytes of a button label are looked at: a Delete after that is not seen (a button stuffed with text neither slows the parse down, nor gets dropped over a word buried deep in it);
// one within the limit is recognised as usual.
func TestSubmitLabelTruncatedAtMax(t *testing.T) {
	filler := strings.Repeat("a ", maxSubmitLabel) // benign text far beyond the cap
	far := guardForms(t, `<form action=/s method=post><input name=q><button>`+filler+` Delete</button></form>`)
	if len(far.Forms) != 1 {
		t.Errorf("Delete sits past byte %d of the label and should not be seen, got %v", maxSubmitLabel, formActions(far))
	}
	near := guardForms(t, `<form action=/s method=post><input name=q><button>Delete `+filler+`</button></form>`)
	if len(near.Forms) != 0 {
		t.Errorf("Delete is at the start of the label, it should be dropped, got %v", formActions(near))
	}
	// boundary: the word falls just within the cap (label = name "" + space + text, so the text starts at byte 2)
	edge := strings.Repeat("a ", (maxSubmitLabel-8)/2) + "Delete"
	in := guardForms(t, `<form action=/s method=post><input name=q><button>`+edge+`</button></form>`)
	if len(in.Forms) != 0 {
		t.Errorf("Delete falls entirely within the cap, it should be dropped, got %v", formActions(in))
	}
	// verify the length directly: the label is at most maxSubmitLabel bytes
	doc := mustParseHTML(t, `<button>`+filler+`</button>`)
	if got := submitLabel(findFirst(doc, "button"), ""); len(got) != maxSubmitLabel {
		t.Errorf("submitLabel should truncate to %d bytes, got %d", maxSubmitLabel, len(got))
	}
}

// (7) the fingerprint only looks at the first fingerprintMaxAttrs attributes: the boundary is verified through behaviour (the two forms swapped by foster parenting differ on an attribute at exactly one index).
// attribute number fingerprintMaxAttrs (the last one looked at) differs -> the fingerprints differ -> nothing is topped up, which is safe;
// from number fingerprintMaxAttrs+1 on nothing is looked at -> the fingerprints are identical -> the top-up proceeds as usual (a deliberate trade-off that caps memory; the boundary is pinned down here, which is not an endorsement of the swap).
func TestFingerprintAttrBoundaryByBehaviour(t *testing.T) {
	swapped := func(commonBefore int) string {
		var pre strings.Builder
		for i := 0; i < commonBefore; i++ {
			fmt.Fprintf(&pre, ` data-c%d=%d`, i, i)
		}
		// the first commonBefore attributes of the two forms are identical and the action after them differs; the first form is inside the table, the second is foster-parented in front of the table (the DOM order is swapped)
		return `<table><form` + pre.String() + ` action="/del" method=post><input name=x></form><input name=hdr><ul><form` +
			pre.String() + ` action="/search" method=get><input name=q></form></ul></table>`
	}
	searchHasX := func(body string) bool {
		_, has := fieldsOf(guardForms(t, body), "https://ex.com/search")["x"]
		return has
	}
	// action is exactly attribute number fingerprintMaxAttrs: it is seen, the fingerprints differ, nothing is topped up
	if searchHasX(swapped(fingerprintMaxAttrs - 1)) {
		t.Error("action is attribute number fingerprintMaxAttrs, the fingerprint should tell the two forms apart, /search should not get field x from /del")
	}
	// action is attribute number fingerprintMaxAttrs+1: it is not seen, the fingerprints are identical, the top-up happens as before (the boundary is pinned down)
	if !searchHasX(swapped(fingerprintMaxAttrs)) {
		t.Error("action is attribute number fingerprintMaxAttrs+1, the fingerprint does not look at it, the top-up should proceed as before (the boundary was changed)")
	}
	// control: one that differs early on (action is attribute number 1) is certainly blocked
	if searchHasX(swapped(0)) {
		t.Error("action is attribute number 1, the fingerprint should tell the two forms apart, /search should not get field x")
	}
}

// ---------- 5. nothing selected in a radio group: pin down the line taken before the change ----------

// before the change: in a radio group without checked, a later one with the same name overrides the earlier one, so the last one is taken. The order [keep, delete] therefore defaults to delete -- this is the line that was already taken before the change,
// not something newly introduced (see the comment on choice); it is pinned down precisely here so that nobody "fixes it in passing" into some behaviour that differs from before the change.
// the group name is not in the verb field table, so the form is not dropped for "the field says delete"; the delete default value under this known line is not changed by this patch.
func TestRadioUncheckedLastWinsPinnedToBase(t *testing.T) {
	cases := []struct{ order, want string }{
		{`<input type=radio name=z value=keep><input type=radio name=z value=delete>`, "delete"},
		{`<input type=radio name=z value=delete><input type=radio name=z value=keep>`, "keep"},
		{`<input type=radio name=z value=a><input type=radio name=z value=b><input type=radio name=z value=c>`, "c"},
	}
	for _, c := range cases {
		info := guardForms(t, `<form action=/a method=post>`+c.order+`<button>Go</button></form>`)
		if len(info.Forms) != 1 || info.Forms[0].Fields["z"] != c.want {
			t.Errorf("%s: without checked the last one should be taken %q (the line taken before the change), got %v", c.order, c.want, info.Forms)
		}
	}
	// one with checked takes priority, but a delete carrying checked does not count (it is treated as not selected and falls back to the last one)
	info := guardForms(t, `<form action=/a method=post><input type=radio name=z value=keep checked><input type=radio name=z value=delete><button>Go</button></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["z"] != "keep" {
		t.Errorf("the keep with checked should take priority, got %v", info.Forms)
	}
}
