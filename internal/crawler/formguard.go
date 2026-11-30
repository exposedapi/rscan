package crawler

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// This file covers the side where "the form itself says it is a destructive action".
//
// The ban on destructive endpoints originally looked only at the action URL (config.IsDangerous). But a
// Rails/Laravel delete button is <form method=post action=/posts/5> + the hidden field _method=delete +
// a valid CSRF token, and there is not one dangerous word in the URL; a bulk operation in an admin
// backend is often the hidden field action=remove_all.
// The reconnaissance stage turns such a form into an injection point, and the request it sends carries
// the fields' own default values -- under a logged-in scan (--cookie) that is a real deletion carrying a
// valid token. All this does is tighten: a form that is recognised is no longer registered, and not one
// of IsDangerous's rules is relaxed.

// skipMethodOverrideWrites controls whether _method=put / patch is also counted as a "write" and dropped.
// Default false: an update (PUT/PATCH) changes data rather than destroys it, and dropping it would lose
// probing for a whole class of edit forms; this is a product trade-off, left for the owner to decide,
// and tightening it is just a matter of changing it to true (one line). _method=delete is unaffected by
// it and always counts as destructive.
const skipMethodOverrideWrites = false

// maxSubmitLabel is how many leading bytes of a button label are looked at at most when judging the
// button's meaning.
// The label is only used to recognise destructive words, so the first few dozen bytes are enough; the
// cap is there so that a button stuffed with text does not slow the parsing down.
const maxSubmitLabel = 256

// verbFieldNames are the field names (lowercase) whose "value decides what to do".
// Only these names go in here: an ordinary field (a comment body that writes delete in it) must not be
// taken for a delete form just because its value contains the word.
var verbFieldNames = map[string]bool{
	"_method": true, "action": true, "act": true, "do": true, "op": true, "cmd": true,
	"command": true, "task": true, "mode": true, "func": true, "operation": true,
}

// deleteVerbs are the base forms of the destructive verbs (the imperative, which is the form written on
// a button). Matching is done by "whole word" (see destructiveText), so dropdown and banner are not
// matched by mistake.
// cancel / clear count too: clicking them cancels an order or empties the shopping cart / the cache, all
// of them operations that change data.
// drop is not here: it has ordinary uses such as "Drop us a line" / "Price drops", and is judged
// separately (see dropObjects).
//
// Only base forms are taken, no past or progressive forms (deleted / cancelled / removing ...): a button
// is an imperative, and "Search deleted items", "Show cancelled orders" and hide_cancelled are about
// "looking at the things that have been deleted" -- they are ordinary search / filter forms, and
// dropping them means needlessly probing less of the GET search forms most worth testing.
var deleteVerbs = []string{
	"delete", "remove", "destroy", "purge", "wipe", "erase", "truncate", "terminate",
	"uninstall", "deactivate", "unsubscribe", "logout", "logoff", "signout", "signoff", "revoke",
	"cancel", "clear",
	// Whole words in other languages (lowercase; loeschen, the ASCII spelling of the German ö, is common
	// in field names).
	// This word list is only "the cheapest few"; the owner needs to review it and add or remove entries
	// according to the languages of the target site.
	"löschen", "loeschen", "supprimer",
}

// pluralVerbs are the verbs that get expanded to the third person (+s): only those that "are almost
// never used as a noun" are taken.
// The plurals of wipe / clear / purge are nouns ("Baby wipes" and "Shop wipes" are benign product
// buttons), so they are not in here -- their imperative base forms (Wipe / Clear / Purge) still count as
// destructive in deleteVerbs as before.
// Verbs with a long enough stem (delete / remove / destroy ...) already have Deletes / Removes
// recognised by deleteStems; registering one more copy here only makes the contract explicit.
var pluralVerbs = []string{
	"delete", "remove", "destroy", "erase", "truncate", "terminate", "uninstall", "deactivate", "unsubscribe", "revoke", "cancel",
}

// deleteNouns are the noun spellings of the verbs above, which the word-form tables cannot expand to.
var deleteNouns = []string{
	"deletion", "removal", "cancellation", "deactivation", "termination", "revocation",
}

// dropObjects is what has to follow drop for it to count as a deletion: Drop table / Drop database do,
// "Drop us a line" and "Drop down" do not.
// drop standing on its own as a single word (it is the whole of the text) counts too.
var dropObjects = map[string]bool{
	"table": true, "tables": true, "database": true, "databases": true, "db": true, "schema": true,
	"collection": true, "collections": true, "index": true, "indexes": true, "indices": true,
	"column": true, "columns": true, "view": true, "views": true, "user": true, "users": true,
	"all": true, "everything": true, "data": true, "cache": true, "account": true, "record": true, "records": true,
}

// deleteStems are the prefixes that are long enough not to collide with other words: all-lowercase
// run-together forms such as removeall, deleteall and purgecache (with no separator and no camel-case
// boundary) are recognised by them. Short words (drop / clear / wipe / cancel) are not prefix-matched:
// dropdown, clearance and clearfix are ordinary page words.
var deleteStems = []string{
	"delete", "remove", "destroy", "purge", "terminate", "truncate", "uninstall", "deactivate",
	"unsubscribe", "revoke", "logout", "logoff", "signout", "signoff",
}

// pastTails are the tails that, appended to a verb stem, turn it into a past or progressive form:
// deleted, removed, destroyed, destroying ...
// A word with such a tail is a description ("the deleted one"), not an imperative, so it is not classed
// destructive by stem prefix (consistent with deleteVerbs taking no past forms).
var pastTails = map[string]bool{"d": true, "ed": true, "ing": true}

// deleteCJK are the CJK spellings, searched directly as substrings with no word splitting (including the
// Traditional Chinese / Japanese / Korean forms of delete, log out, deregister and cancel).
// It likewise needs the owner's review.
var deleteCJK = []string{
	"删除", "移除", "清空", "注销", "退出登录", "取消", "卸载", "停用", "销毁", "清除", "作废", "삭제",
	"刪除", "登出", "註銷", "削除", "ログアウト", "로그아웃", "취소",
}

// cjkBenignPhrases are the everyday phrases that "contain a destructive word as a substring but are
// talking about something else". CJK does not split words on spaces, so deleteCJK can only search by
// substring, and the short words (登出 log out / 取消 cancel / 停用 deactivate / 注销 deregister /
// 作废 void) are matched by mistake inside everyday words: 刊登出租 (advertise a rental),
// 获取消息 (fetch a message), 领取消费券 (claim a voucher), 备注销售价 (note the sale price),
// 暂停用餐 (pause dining), 制作废料 (production scrap) ... A benign publish / fetch form taken for a log
// out or a cancel and dropped is a worse under-scan than before the change.
// Before the judgement these phrases are erased whole (replaced with a space), and deleteCJK then
// searches what is left -- a real destructive word right beside one ("刊登出租 登出") is still recognised.
//
// Result of reviewing deleteCJK word by word (2026-10-01):
//   - 登出 (log out): 刊登出租 / 刊登出售 / 刊登出來, and the run-together forms of 登 + 出租 / 出售 / 出讓 / 出賣 / 出來 / 出生; "登出現有裝置" is not erased (that one is a real log out);
//   - 取消 (cancel): 获取消息 / 领取消费券 / 采取消极 / 吸取消化 / 提取消耗 / 获取消毒液 / 争取消防;
//   - 注销 (deregister): 备注销售 / 备注销量; 停用 (deactivate): 停用词 / 暂停用餐; 作废 (void): 制作废 / 工作废 / 操作废 / 创作废 / 著作废 / 耕作废 / 动作废;
//   - 删除 / 移除 / 清空 / 清除 / 卸载 / 销毁 / 退出登录 and the Japanese and Korean spellings: no substring use inside an everyday word was found, left alone.
//
// Only phrases that can be erased precisely are taken, and this is not widened into a general rule about
// "the characters before and after": erasing too much would let a real 登出 / 取消 slip through
// (登出帳號 and 取消订单 must still be dropped).
var cjkBenignPhrases = []string{
	"刊登出", "登出租", "登出售", "登出讓", "登出让", "登出賣", "登出卖", "登出來", "登出来", "登出生",
	"取消息", "取消费", "取消費", "取消化", "取消极", "取消極", "取消耗", "取消毒", "取消防",
	"注销售", "注销量", "停用词", "停用詞", "停用餐",
	"制作废", "工作废", "操作废", "创作废", "著作废", "耕作废", "动作废", "動作废",
}

// cjkStateMarks are the characters placed in front of a verb to say "has already happened / was done
// to": 已取消订单 (a cancelled order), 被删除的评论 (a deleted comment), 未注销 (not deregistered).
// This is a description, not an imperative, consistent with English taking only base forms and not
// deleted / cancelled (see deleteVerbs).
var cjkStateMarks = []string{"已", "被", "未"}

// cjkStateSuffixes are the completed forms in Japanese and Korean, such as "...済み / ...된".
var cjkStateSuffixes = []string{"削除済", "삭제된", "삭제됨", "취소된", "취소됨", "ログアウト済"}

// cjkBenign merges the three tables above into one replacer (at the same position strings.Replacer takes
// the first match in argument order, so the phrases never swallow one another).
var cjkBenign = buildCJKBenign()

func buildCJKBenign() *strings.Replacer {
	var pairs []string
	for _, w := range cjkBenignPhrases {
		pairs = append(pairs, w, " ")
	}
	for _, m := range cjkStateMarks {
		for _, w := range deleteCJK {
			pairs = append(pairs, m+w, " ")
		}
	}
	for _, w := range cjkStateSuffixes {
		pairs = append(pairs, w, " ")
	}
	return strings.NewReplacer(pairs...)
}

// deleteWordSet is the whole-word table expanded from the verb base forms and the third person (+s) of
// pluralVerbs, plus the noun spellings.
// There is no +es: not one of these verbs ends in s / x / ch / sh, and the es form (deletees ...) is not
// a real word at all.
var deleteWordSet = buildDeleteWordSet()

func buildDeleteWordSet() map[string]bool {
	m := make(map[string]bool, len(deleteVerbs)+len(pluralVerbs)+len(deleteNouns))
	for _, v := range deleteVerbs {
		m[v] = true
	}
	for _, v := range pluralVerbs {
		m[v+"s"] = true
	}
	for _, w := range deleteNouns {
		m[w] = true
	}
	return m
}

// splitWords splits a piece of text into lowercase words: a non-letter (space, underscore, hyphen, dot,
// digit) is a separator, and the position where lowercase is followed by uppercase (btnDelete) is cut
// as well.
func splitWords(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range s {
		if !unicode.IsLetter(r) {
			flush()
			prev = 0
			continue
		}
		if unicode.IsLower(prev) && unicode.IsUpper(r) {
			flush()
		}
		cur = append(cur, r)
		prev = r
	}
	flush()
	return out
}

// deleteWord decides whether a word is a destructive verb: a whole-word match, or it starts with a long
// enough verb stem (a past or progressive tail excepted).
func deleteWord(w string) bool {
	if deleteWordSet[w] {
		return true
	}
	for _, st := range deleteStems {
		if strings.HasPrefix(w, st) {
			return !pastTails[w[len(st):]]
		}
	}
	return false
}

// destructiveText decides whether a name / value / button text is talking about a destructive action.
// It judges by word and does no substring matching: dropdown, banner and clearance none of them count.
func destructiveText(s string) bool {
	if s == "" {
		return false
	}
	cjk := cjkBenign.Replace(s)
	for _, w := range deleteCJK {
		if strings.Contains(cjk, w) {
			return true
		}
	}
	toks := splitWords(s)
	for i, t := range toks {
		next := ""
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		if t == "drop" { // for drop, look at what it drops: Drop table does, Drop down / "Drop us a line" do not
			if dropObjects[next] || (next == "" && len(toks) == 1) {
				return true
			}
			continue
		}
		if deleteWord(t) {
			return true
		}
		// "sign out" / "log out" / "log off" were split into two words, join them back and look again
		if next != "" && deleteWordSet[t+next] {
			return true
		}
	}
	return false
}

// hasVisibleLabel decides whether a piece of text is "a visible label": more than one character once
// whitespace is trimmed.
// A single character (x / × / ✕ / 🗑) is the glyph of an icon button and says nothing about what the
// button does, so in that case title / aria-label must be consulted as well.
func hasVisibleLabel(s string) bool {
	return utf8.RuneCountInString(strings.TrimSpace(s)) > 1
}

// submitLabel joins a submit control's name, value and visible text (the text inside a button, the alt
// of an image button) into one piece of text.
// title / aria-label are consulted only when the control has no visible text: they are often a
// sentence-long hint ("Search or clear filters"), and carrying a destructive word along does not mean
// the button will delete anything; only an icon button (with no text) relies on them to be recognised
// as a Delete.
func submitLabel(x *html.Node, name string) string {
	var b strings.Builder
	b.WriteString(name)
	visible := false
	for _, k := range []string{"value", "alt"} {
		if v, ok := attr(x, k); ok && v != "" {
			b.WriteByte(' ')
			b.WriteString(v)
			if !strings.EqualFold(x.Data, "button") && hasVisibleLabel(v) { // a button's value is not displayed in the interface
				visible = true
			}
		}
	}
	if strings.EqualFold(x.Data, "button") {
		t := textOf(x)
		b.WriteByte(' ')
		b.WriteString(t)
		visible = hasVisibleLabel(t)
	}
	if !visible {
		for _, k := range []string{"title", "aria-label"} {
			if v, ok := attr(x, k); ok && v != "" {
				b.WriteByte(' ')
				b.WriteString(v)
			}
		}
	}
	s := b.String()
	if len(s) > maxSubmitLabel {
		s = s[:maxSubmitLabel]
	}
	return s
}

// formIsDestructive decides whether submitting a form with its default values would be a destructive
// action.
//
//	a. the value of an action field (_method / action / op / cmd ...) contains a destructive word -- this is the field saying so itself;
//	b. the form has clickable submit buttons, and the name + value + text of every one of them is destructive -- all the user can do is delete.
//
// One normal submit button (save, search, post) and it does not count: the form is probed as usual, and
// the name of a delete button is not merged into the default fields (see parseForm), so a form with the
// two named buttons Save + Delete sends action=save, not the delete of the last button.
// A form with no submit control at all (submitted by script) is judged by a only.
func formIsDestructive(f *Form) bool {
	if f == nil {
		return false
	}
	for _, name := range f.Order {
		low := strings.ToLower(strings.TrimSpace(name))
		if !verbFieldNames[low] {
			continue
		}
		v := f.Fields[name]
		if destructiveText(v) {
			return true
		}
		if skipMethodOverrideWrites && low == "_method" {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "put", "patch":
				return true
			}
		}
	}
	// A form with not one "clickable submit control" can only be submitted by JS.
	// The counting criterion above then never holds (submitTotal == 0), so before this rule was added a
	// bulk-delete form only had to write its button as disabled / type=button / simply use an <a>, and
	// it would be registered as a benign form; the probing stage really did POST to it, with the form's
	// own valid CSRF token still in the body.
	// On 2026-10-09 all four shapes were measured slipping through (see formguard_deadbtn_test.go).
	//
	// Two restrictions, there to cover only the genuinely harmful class and to leave existing behaviour
	// alone:
	//
	// 1. Only non-GET forms are looked at. A GET form submitted with its default values cannot delete
	//    anything (and the whole crawler only follows GET), while "remove/clear in the button text" is
	//    extremely common on search forms -- `<button type=button>Remove filter</button>` removes a
	//    filter condition, not data. Without this restriction a whole swathe of normal search boxes
	//    would be dropped (only-type-button-remove in the existing guard TestBenignFormsKept is exactly
	//    this shape, and it was measured being dropped by mistake).
	// 2. This evidence is only looked at when submitTotal == 0. Forms carrying a clickable submit button
	//    (including "Save + a greyed-out Delete" and "Save + a type=button Delete") behave word for word
	//    as they did before this rule was added -- such a form submitted with its default values goes
	//    through Save, which is already guaranteed by submit() not merging in the name of a destructive
	//    button.
	if f.Method != "GET" && f.submitTotal == 0 && f.deadDestructive {
		return true
	}
	return f.submitTotal > 0 && f.submitBenign == 0
}

// deadClickLabel takes the text of an element that "looks clickable but is not a submit control" (<a>,
// or a div/span with role=button).
// Anything outside those two kinds returns an empty string.
//
// title / aria-label are consulted only when there is no visible text, the same rule as submitLabel:
// they are often a sentence-long hint, and carrying a destructive word along does not mean this thing
// will delete data; only an icon button (with no text) relies on them to be recognised.
func deadClickLabel(x *html.Node) string {
	tag := strings.ToLower(x.Data)
	if tag != "a" {
		r, ok := attr(x, "role")
		if !ok || !strings.EqualFold(strings.TrimSpace(r), "button") {
			return ""
		}
	}
	if t := textOf(x); hasVisibleLabel(t) {
		return t
	}
	for _, k := range []string{"title", "aria-label"} {
		if v, ok := attr(x, k); ok && v != "" {
			return v
		}
	}
	return ""
}

// formIsDialog decides whether a form is method=dialog: it only closes the dialog, and the browser sends
// no request at all.
func formIsDialog(n *html.Node) bool {
	v, ok := attr(n, "method")
	return ok && strings.EqualFold(strings.TrimSpace(v), "dialog")
}

// extractForm registers a <form> node into the page info: a dialog form is not registered, a destructive
// form is dropped and counted, and the rest are registered together with their formaction variants.
//
// The dropping happens here, not later in the crawler: the variants are not generated either, and
// pointsFromForm stays exactly as it was.
func extractForm(info *PageInfo, docURL, base *url.URL, n *html.Node, own *formOwn) {
	if formIsDialog(n) {
		return
	}
	f := parseForm(docURL, base, n, own)
	if formIsDestructive(f) {
		info.DroppedForms++
		return
	}
	info.Forms = append(info.Forms, f)
	// A submit button carrying formaction overrides the form's own action.
	// One set of fields can hit several endpoints; recognising only form.action sees just one of them.
	for _, ov := range formOverrides(base, n, own) {
		info.Forms = append(info.Forms, applyOverride(f, ov))
	}
}
