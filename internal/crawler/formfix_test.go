package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// 这组测试守的是表单模型审查 (H1) 之后补上的五处修复:
//  1. 解析器指针补全的"序号对不上"(表格里的表单 + 被寄养出去的表单) 要靠属性指纹挡住, 不能只比数量;
//  2. 下拉框 / 单选的默认值和改动前一致, 只认显式的 selected / checked, 且绝不让显式标记把默认值变成删除;
//  3. 删除类词只认祈使句 (Delete / Remove ……), 描述性的 "Search deleted items" 之类的良性表单不能被丢;
//  4. form= 指向"挂不上"的表单 (超出各项上限) 时, 控件必须留在原表单, 不能两边都没有;
//  5. 落在表单外面的良性提交按钮 (解析器指针归过来的) 不能把"自己唯一的提交是 Delete"的表单救回来。

// ---------- 1. 序号错位 (foster parenting) ----------

// 复现: <table><form A>..</form><input name=hdr><ul><form B>..</form></ul></table>。
// ul 在表格里会被寄养到表格前面, B 在 DOM 里排在 A 前面, 词法顺序却是 A、B —— 表单数量相等, 序号互换。
// 改前: A 拿到 B 的控件, B 拿到 A 的 (良性的 /search 继承 _method=delete 被丢掉, 删除表单反倒多出 q 字段被探测)。
func TestPointerPassSwappedFormsGetNothing(t *testing.T) {
	cases := map[string]string{
		"extract-level": `<table><form action="/del" method=post><input type=hidden name=_method value=delete><input name=x></form><input name=hdr><ul><form action="/search" method=get><input name=q></form></ul></table>`,
		"rails-delete":  `<table><form action=/posts/5/x method=post><input type=hidden name=authenticity_token value=tok><button type=submit>Delete</button></form><input name=hdr><ul><form action=/search method=get><input name=q><button>Search</button></form></ul></table>`,
	}
	for name, body := range cases {
		info := guardForms(t, body)
		if info.DroppedForms != 0 {
			t.Errorf("%s: 良性的 /search 不该被当成删除表单丢掉 (DroppedForms=%d)", name, info.DroppedForms)
		}
		var sawSearch bool
		for _, f := range info.Forms {
			if strings.HasSuffix(f.Action, "/search") {
				sawSearch = true
				for _, bad := range []string{"_method", "authenticity_token", "hdr"} {
					if _, has := f.Fields[bad]; has {
						t.Errorf("%s: /search 不该继承别的表单的字段 %s: %v", name, bad, f.Fields)
					}
				}
				continue
			}
			if _, has := f.Fields["q"]; has {
				t.Errorf("%s: %s 不该拿到 /search 的字段 q: %v", name, f.Action, f.Fields)
			}
		}
		if !sawSearch {
			t.Errorf("%s: /search 必须照常登记, 实际 %v", name, formActions(info))
		}
	}
}

// 对照: 序号对得上的两个表格表单 (各自带属性) 仍然各拿各的 —— 指纹不能把正常的补全一并挡掉。
func TestPointerPassCorrectOrderStillMerges(t *testing.T) {
	info := guardForms(t, `<table><form action="/a" method=post id=fa><tr><td><input name=a1></td></tr></form><form action="/b" method=get class=b><tr><td><input name=b1></td></tr></form></table>`)
	a, b := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["a1"]; !has {
		t.Errorf("a1 应归 /a: %v", a)
	}
	if _, has := b["b1"]; !has {
		t.Errorf("b1 应归 /b: %v", b)
	}
	if _, has := a["b1"]; has {
		t.Errorf("/a 不该有 b1: %v", a)
	}
	if _, has := b["a1"]; has {
		t.Errorf("/b 不该有 a1: %v", b)
	}
}

// 扫描那边的表单和 DOM 的逐个对不上 (这里模拟成 DOM 第 0 个表单的指纹被换掉) 时, pointerControls 一个都不补。
func TestPointerPassFingerprintMismatchFailsSafe(t *testing.T) {
	body := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	o := newFormOwn(mustParseHTML(t, body), []byte(body))
	if got := o.pointerControls(o.forms[0]); len(got) != 1 {
		t.Fatalf("基线: 应补到 z, 实际 %v", got)
	}
	o2 := newFormOwn(mustParseHTML(t, body), []byte(body))
	o2.fps[0] = formFingerprint(nil)
	if got := o2.pointerControls(o2.forms[0]); got != nil {
		t.Errorf("指纹对不上时不该补任何东西, 实际 %v", got)
	}
}

// 指纹对属性敏感: 同一个标记两边逐字相同, 换任何一个属性取值就不同。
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
		t.Error("相同属性的指纹必须相同")
	}
	for _, other := range [][]html.Attribute{
		mk("action", "/b", "method", "post"), mk("action", "/a", "method", "get"), mk("action", "/a"), mk("id", "x", "action", "/a", "method", "post"), nil,
	} {
		if formFingerprint(other) == a {
			t.Errorf("属性不同指纹不该相同: %v", other)
		}
	}
}

// 端到端 (经过真实抓取): 复现页上 Delete 表单 (/posts/5/x) 不能多出 POST 注入点, 良性的 /search 路径点照旧。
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
		t.Errorf("Delete 表单不该多出 POST 注入点:\n%s", keys)
	}
	if !strings.Contains(keys, "GET /search ") {
		t.Errorf("良性的 /search 必须照旧登记注入点:\n%s", keys)
	}
}

// ---------- 2. 下拉框 / 单选的默认值 ----------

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

// refFirstOption 是改动前 firstOption 的逻辑 (参照实现): 第一个 value 非空、或文字非空的选项, 都没有退回 rscan。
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

// 没有 selected 的下拉框, 默认值逐个和改动前一致 (含 value="" 的占位项: 取它的文字, 不跳过)。
// 穷举 1~4 个选项、每个选项六种写法。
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
				t.Errorf("%s: 默认值应与改动前一致 %q, 实际 %q", b.String(), want, got)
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
		t.Fatalf("穷举数量不对: %d", n)
	}
}

// 复现 (审查者): 动作字段名不在 verbFieldNames 里的下拉框, 占位项后面是 delete。
// 改前 (H1 跳过占位项): 默认变成 delete, 表单不会被丢, 侦察会 POST bulk_action=delete。
func TestSelectDefaultNamedBulkActionKeepsBaseValue(t *testing.T) {
	for _, c := range []struct{ name, sel, want string }{
		{"bulk_action", `<select name=bulk_action><option value="">Choose an action</option><option value=delete>Delete</option><option value=archive>Archive</option></select>`, "Choose an action"},
		{"bulk", `<select name=bulk><option value="">Choose</option><option value=delete>Delete</option></select>`, "Choose"},
		{"batch", `<select name=batch><option value="">-</option><option value=remove_all>x</option></select>`, "-"},
	} {
		info := guardForms(t, `<form method=post action="/bulk">`+c.sel+`<input name=note><input type=submit value=Apply></form>`)
		if len(info.Forms) != 1 {
			t.Fatalf("%s: 表单应照常登记, 实际 %v", c.name, formActions(info))
		}
		got := info.Forms[0].Fields[c.name]
		if got != c.want {
			t.Errorf("%s: 默认值应与改动前一致 %q, 实际 %q", c.name, c.want, got)
		}
		if destructiveText(got) {
			t.Errorf("%s: 默认值不该是删除类: %q", c.name, got)
		}
	}
}

// 显式的 selected 才改默认值; 但 selected 落在删除类选项上、或 value 明写成空串, 都退回第一个选项 (和改动前一样)。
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
			t.Errorf("%s: 下拉框默认应为 %q, 实际 %v", c.name, c.want, info.Forms)
		}
	}
}

// 单选组没人选中时和改动前一样取最后一个 (不翻转): [delete, keep] 默认仍是 keep, 镜像 [keep, delete] 仍是 delete。
// 穷举 1~4 个单选, 值取 a / delete / b, 全部没有 checked。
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
			// 组名用 pick (不在动词字段表里), 这样只测默认值, 不触发"字段说删除"的丢弃
			info := guardForms(t, `<form action="/f">`+b.String()+`<input name=q></form>`)
			want := prefix[len(prefix)-1]
			if len(info.Forms) != 1 || info.Forms[0].Fields["pick"] != want {
				t.Errorf("%s: 无 checked 的单选组默认应取最后一个 %q, 实际 %v", b.String(), want, info.Forms)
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
		t.Fatalf("穷举数量不对: %d", n)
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
			t.Errorf("%s: 默认应为 %q, 实际 %v", c.name, c.want, info.Forms)
		}
	}
	// 动作字段名的单选组: 没人选中取最后一个 (和改动前一样); 最后一个是删除就由"字段说删除"这条丢掉整个表单, 不探测
	info := guardForms(t, `<form method=post action="/f"><input type=radio name=action value=view><input type=radio name=action value=delete><input name=q></form>`)
	if len(info.Forms) != 0 || info.DroppedForms != 1 {
		t.Errorf("action 单选组默认落在 delete 上, 应丢弃该表单, 实际 %v dropped=%d", formActions(info), info.DroppedForms)
	}
	info = guardForms(t, `<form method=post action="/f"><input type=radio name=action value=delete checked><input type=radio name=action value=view><input name=q></form>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["action"] != "view" {
		t.Errorf("checked 落在 delete 上不算数, 应保留表单并取 view, 实际 %v", info.Forms)
	}
}

// ---------- 3. 删除类词: 只认祈使句 ----------

func TestSubmitLabelBenignVersusDestructive(t *testing.T) {
	benign := []string{
		"Search deleted items", "Show cancelled orders", "Show canceled orders", "Drop us a line", "Price drops",
		"Search removed posts", "Clearing house", "Cleared", "Deleted posts", "Removing duplicates", "Search", "Drop down",
		"Drop me a note", "Drop a line", "Archive", "Go",
		// H1G: 日常词里含删除类词的子串 / 名词复数 (见 formfix2_test.go)
		"刊登出租", "刊登出售", "获取消息", "已取消订单", "Shop wipes",
	}
	for _, l := range benign {
		info := guardForms(t, `<form action=/s method=get><input name=q><button type=submit>`+l+`</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("良性标签 %q 的表单必须保留, 实际 %v", l, formActions(info))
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
			t.Errorf("删除类标签 %q 的唯一提交按钮, 表单应丢弃, 实际 %v", l, formActions(info))
		}
	}
}

// title / aria-label 只在没有可见文字时才看: 带可见文字的 Search 按钮, 提示里夹一个 clear 不算删除;
// 图标按钮 (没有文字或只有一个字形) 靠它们认出是 Delete。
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
			t.Errorf("%s: 有可见文字, title / aria 里的词不该丢表单, 实际 %v", b, formActions(info))
		}
	}
	dropped := []string{
		`<button aria-label="Delete item"><svg></svg></button>`,
		`<button title="Delete"><i class=ico></i></button>`,
		`<button aria-label="Remove">×</button>`,
		`<button aria-label="Remove">x</button>`,
		`<button value="Go now" aria-label="Delete"><i class=ico></i></button>`, // button 的 value 不显示在界面上
		`<input type=submit title="Delete">`,
		`<input type=image src=/i.png title="Sign out">`,
	}
	for _, b := range dropped {
		info := guardForms(t, `<form action=/s method=post>`+b+`</form>`)
		if len(info.Forms) != 0 {
			t.Errorf("%s: 图标按钮靠 title / aria 认出删除, 应丢弃, 实际 %v", b, formActions(info))
		}
	}
}

// 动作字段的取值: 描述性的 (hide_cancelled / show_deleted) 不算, 祈使的 (cancel_order / removeall) 算。
func TestVerbFieldValuesImperativeOnly(t *testing.T) {
	kept := []string{"hide_cancelled", "show_deleted", "removed", "deleted", "cancelled", "dropdown", "include_removed_items"}
	for _, v := range kept {
		info := guardForms(t, `<form action=/e method=post><input type=hidden name=mode value=`+v+`><input name=q><button>Go</button></form>`)
		if len(info.Forms) != 1 {
			t.Errorf("mode=%s 是描述性的, 表单必须保留, 实际 %v", v, formActions(info))
		}
	}
	for _, v := range []string{"cancel_order", "removeall", "deleteall", "purgeCache", "delete", "remove_all", "clear", "drop_table"} {
		info := guardForms(t, `<form action=/e method=post><input type=hidden name=mode value=`+v+`><input name=q></form>`)
		if len(info.Forms) != 0 {
			t.Errorf("mode=%s 是删除类, 应丢弃, 实际 %v", v, formActions(info))
		}
	}
}

// ---------- 4. form= 与各项上限 ----------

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

// 目标表单超出 maxFormsPerPage 时挂不上, 控件必须留在原表单 (改前两边都没有); 没超出的照常挪走。
func TestFormAttrBeyondFormsPerPageStaysInEnclosingForm(t *testing.T) {
	info := guardForms(t, manyForms(maxFormsPerPage+10, fmt.Sprintf(`<input name=moves form=f%d><input name=stays form=f%d>`, maxFormsPerPage-1, maxFormsPerPage)))
	f0 := fieldsOf(info, "https://ex.com/f0")
	last := fieldsOf(info, fmt.Sprintf("https://ex.com/f%d", maxFormsPerPage-1))
	beyond := fieldsOf(info, fmt.Sprintf("https://ex.com/f%d", maxFormsPerPage))
	if _, has := f0["moves"]; has {
		t.Errorf("目标在上限以内, moves 应挪走: %v", f0)
	}
	if _, has := last["moves"]; !has {
		t.Errorf("moves 应归第 %d 个表单: %v", maxFormsPerPage, last)
	}
	if _, has := f0["stays"]; !has {
		t.Errorf("目标超出 maxFormsPerPage 挂不上, stays 必须留在原表单: %v", f0)
	}
	if _, has := beyond["stays"]; has {
		t.Errorf("超出上限的表单不接收补进来的控件: %v", beyond)
	}
}

// 整页 form= 控件超过 maxFormAttrControls 的部分挂不上, 留在原表单; 之前的照常挪走。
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
			t.Errorf("%s 在整页上限以内, 应挪到目标表单: src 里仍有", name)
		}
		if _, has := fieldsOf(info, fmt.Sprintf("https://ex.com/t%d", i%targets))[name]; !has {
			t.Errorf("%s 应出现在目标表单 t%d", name, i%targets)
		}
	}
	for i := maxFormAttrControls; i < total; i++ {
		name := fmt.Sprintf("c%d", i)
		if _, has := src[name]; !has {
			t.Errorf("%s 超出整页 form= 上限挂不上, 必须留在原表单", name)
		}
		if _, has := fieldsOf(info, fmt.Sprintf("https://ex.com/t%d", i%targets))[name]; has {
			t.Errorf("%s 不该出现在目标表单", name)
		}
	}
}

// 目标表单已经挂满 maxFieldsPerForm 个的, 多出来的控件留在原表单。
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
		t.Errorf("目标应恰好挂满 %d 个, 实际 %d", maxFieldsPerForm, len(tgt))
	}
	for i := 0; i < maxFieldsPerForm+6; i++ {
		name := fmt.Sprintf("c%d", i)
		_, inSrc := src[name]
		_, inTgt := tgt[name]
		if inSrc == inTgt {
			t.Errorf("%s 必须恰好在一个表单里 (src=%v tgt=%v)", name, inSrc, inTgt)
		}
		if i < maxFieldsPerForm && !inTgt {
			t.Errorf("%s 在目标的名额以内, 应挪过去", name)
		}
	}
}

// 指针补全的边界: 恰好 formIndexCap 个表单照常补, 多一个就不补; 只服务前 maxFormsPerPage 个表单。
func TestPointerPassFormCountBoundaries(t *testing.T) {
	tbl := `<table><form action="/p" method=post><tr><td><input name=z></td></tr></form></table>`
	// mk 生成 nSimple 个普通表单, 表格表单插在第 tableAt 个普通表单之前 (即它的序号就是 tableAt)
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
	if !hasZ(mk(formIndexCap-1, 0)) { // 共 formIndexCap 个表单
		t.Error("恰好 formIndexCap 个表单时应照常补全")
	}
	if hasZ(mk(formIndexCap, 0)) { // 共 formIndexCap+1 个
		t.Error("超过 formIndexCap 个表单不做指针补全")
	}
	if !hasZ(mk(maxFormsPerPage-1, maxFormsPerPage-1)) { // 表格表单序号 maxFormsPerPage-1
		t.Error("序号在 maxFormsPerPage 以内的表单应补全")
	}
	if hasZ(mk(maxFormsPerPage, maxFormsPerPage)) { // 序号 maxFormsPerPage
		t.Error("序号达到 maxFormsPerPage 的表单不补全")
	}
}

// ---------- 5. 落在外面的良性提交按钮不"救"自己已有提交的删除表单 ----------

func TestPointerOwnedBenignSubmitDoesNotRescueDeleteForm(t *testing.T) {
	// 表单自己唯一的提交是 Delete, 后面落在 div 里的 Search 提交是解析器指针归过来的, 不算
	info := guardForms(t, `<div><form action=/posts/5 method=post><button>Delete</button></div><div><input name=search><input type=submit value=Search></div>`)
	if len(info.Forms) != 0 || info.DroppedForms != 1 {
		t.Errorf("外面的 Search 不该救回 Delete 表单, 实际 %v dropped=%d", formActions(info), info.DroppedForms)
	}
	// 对照: 表格布局里只有外面的良性提交、表单自己没有任何提交 —— 照常保留并补出字段
	info = guardForms(t, `<table><form action=/c method=post><tr><td><input name=z></td><td><input type=submit value=Search></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["z"] == "" {
		t.Errorf("只有指针归来的良性提交的表单必须保留, 实际 %v", info.Forms)
	}
	// 对照: 表格布局里表单自己没有任何提交, 按钮全是指针归来的 (购物车的 Update + Remove) —— 它们就是这个表单的按钮, 良性的照常救它
	info = guardForms(t, `<table><form action=/cart method=post><tr><td><input name=qty value=1></td><td><input type=submit value=Update></td><td><input type=submit name=rm value=Remove></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Fields["qty"] == "" {
		t.Errorf("表格布局里 Update + Remove 的表单必须保留, 实际 %v", info.Forms)
	}
	if _, has := info.Forms[0].Fields["rm"]; has {
		t.Errorf("Remove 按钮的名字不并进默认字段: %v", info.Forms[0].Fields)
	}
	// 对照: 外面的删除类按钮仍然加重 —— 自己的提交只有良性的 Save 也不受影响, 但自己什么提交都没有、外面只有 Remove 时丢弃
	info = guardForms(t, `<table><form action=/cart method=post><tr><td><input name=qty value=1></td><td><input type=submit value=Remove></td></tr></form></table>`)
	if len(info.Forms) != 0 {
		t.Errorf("只有指针归来的 Remove 的表单应丢弃, 实际 %v", formActions(info))
	}
	// 对照: 表单自己的后代里有良性提交 —— 仍然救得回 Delete
	info = guardForms(t, `<form action=/posts/5 method=post><input name=t><button>Save</button><button>Delete</button></form>`)
	if len(info.Forms) != 1 {
		t.Errorf("自己的 Save 提交应让表单保留, 实际 %v", formActions(info))
	}
	// 对照: form= 指过来的良性按钮同样算 (写明归它)
	info = guardForms(t, `<form id=F action=/posts/5 method=post><input name=t><button>Delete</button></form><button form=F>Save</button>`)
	if len(info.Forms) != 1 {
		t.Errorf("form= 指过来的 Save 应让表单保留, 实际 %v", formActions(info))
	}
}
