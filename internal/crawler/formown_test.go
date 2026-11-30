package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 这组测试守的是"表单控件的归属按规范算": form=ID、以及解析器的 form 指针 (表格布局)。
//
// 控件的所有者不止祖先一种。<table><form><tr><td><input> 里 <form> 被解析器放在表格外面、立刻弹出,
// input 落在单元格里, 不是后代 —— 以前这类表单解析出零个字段 (POST 表单零字段登记不出任何注入点)。
// 全部只"补"字段, 不删原有字段; 这不是"页面上随便一个 input 都算"(那一条被否掉了, 见 TestOrphanControlsStillNotRegistered)。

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
			t.Errorf("%s: 没有登记表单 %s, 实际 %v", c.name, c.action, formActions(info))
			continue
		}
		for _, w := range c.want {
			if _, ok := f[w]; !ok {
				t.Errorf("%s: 字段 %s 应归这个表单, 实际 %v", c.name, w, f)
			}
		}
	}
}

// form=ID 的 select 的默认值走和后代 select 同一套规则: 有 selected 取它, 否则第一个有内容的选项 (占位项也算)。
func TestFormAttrControlValues(t *testing.T) {
	info := guardForms(t, `<select name=se form=F1><option value="">pick</option><option value=o2>b</option></select><select name=sf form=F1><option value=x>x</option><option value=o3 selected>c</option></select><form id=F1 action="/c"><input name=q></form>`)
	f := fieldsOf(info, "https://ex.com/c")
	if f["se"] != "pick" || f["sf"] != "o3" {
		t.Errorf("form= 的 select 默认值应为 se=pick sf=o3, 实际 %v", f)
	}
}

// 写了 form=另一个表单 的后代控件不属于外层表单; 属于被指的那个。
func TestFormAttrDescendantBelongsToOtherForm(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=a1><input name=moved form=B></form>
		<form id=B action="/b" method=post><input name=b1></form>`)
	a, b := fieldsOf(info, "https://ex.com/a"), fieldsOf(info, "https://ex.com/b")
	if _, has := a["moved"]; has {
		t.Errorf("moved 写了 form=B, 不该留在 A: %v", a)
	}
	if _, has := b["moved"]; !has {
		t.Errorf("moved 应归 B: %v", b)
	}
	if _, has := a["a1"]; !has {
		t.Errorf("A 自己的字段不能丢: %v", a)
	}
}

// 对照: form= 指向页面上不存在的 id, 或指向自己的 id —— 控件留在原表单, 和以前一样。
func TestFormAttrUnknownOrSelfIdKeepsEnclosing(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=x form=nosuch><input name=y form=A><input name=z></form>`)
	f := fieldsOf(info, "https://ex.com/a")
	for _, n := range []string{"x", "y", "z"} {
		if _, has := f[n]; !has {
			t.Errorf("%s 应留在 A: %v", n, f)
		}
	}
}

// 表单外面、form=ID 指过来的提交按钮带 formaction, 也要产生变体; 写了 form=别的 的后代按钮不算外层表单的。
func TestFormActionButtonOutsideFormAndForeignButton(t *testing.T) {
	info := guardForms(t, `<form id=A action="/a" method=post><input name=t><button formaction="/mine" form=A>m</button><button formaction="/theirs" form=B>t</button></form>
		<form id=B action="/b" method=post><input name=u></form>
		<button form=A formaction="/outside">o</button>`)
	got := strings.Join(formActions(info), " | ")
	for _, want := range []string{"/mine", "/outside", "/theirs"} {
		if !strings.Contains(got, want) {
			t.Errorf("变体 %s 缺失: %s", want, got)
		}
	}
	// /theirs 的变体应该带 B 的字段 u, 不是 A 的 t
	for _, f := range info.Forms {
		if strings.HasSuffix(f.Action, "/theirs") {
			if _, has := f.Fields["u"]; !has {
				t.Errorf("/theirs 变体应带 B 的字段: %v", f.Fields)
			}
			if _, has := f.Fields["t"]; has {
				t.Errorf("/theirs 变体不该带 A 的字段: %v", f.Fields)
			}
		}
		if strings.HasSuffix(f.Action, "/outside") {
			if _, has := f.Fields["t"]; !has {
				t.Errorf("/outside 变体应带 A 的字段: %v", f.Fields)
			}
		}
	}
}

// 对照 (被否掉的"无 form 的 input 名"): 页面上不属于任何表单的 input 不能被塞进随便哪个表单。
func TestOrphanControlsStillNotRegistered(t *testing.T) {
	info := guardForms(t, `<input name=orphan_before><form action="/a" method=post><input name=x></form><input name=orphan_after>
		<div><input name=orphan_div></div><form action="/b" method=post><input name=y></form>`)
	for _, act := range []string{"https://ex.com/a", "https://ex.com/b"} {
		for n := range fieldsOf(info, act) {
			if strings.HasPrefix(n, "orphan") {
				t.Errorf("%s 不该吃到页面上的游离控件 %s", act, n)
			}
		}
	}
}

// 对照: 正常结构的页面 (控件都在表单里) 解析结果不变, 并且不触发指针扫描。
func TestOrdinaryFormsUnchangedAndNoPointerPass(t *testing.T) {
	body := `<html><body><form action="/a" method=post><input name=x value=1><select name=s><option value=o>o</option></select></form>
		<form action="/b"><input name=q><button name=go value=1>Go</button></form></body></html>`
	info := guardForms(t, body)
	if len(info.Forms) != 2 || len(info.Forms[0].Fields) != 2 || len(info.Forms[1].Fields) != 2 {
		t.Fatalf("普通表单应原样解析, 实际 %v", info.Forms)
	}
	doc := mustParseHTML(t, body)
	o := newFormOwn(doc, []byte(body))
	if o.orphans {
		t.Error("没有游离具名控件, orphans 应为 false")
	}
	for _, f := range o.forms {
		if got := o.pointerControls(f); got != nil {
			t.Errorf("没有游离控件的页面不该补任何东西: %v", got)
		}
	}
	if o.ptrDone {
		t.Error("没有游离控件的页面不该付指针扫描那一遍")
	}
	// 没有任何表单的页面: 游离控件有, 但没有表单可补, 同样不扫
	body2 := `<html><body><input name=q><div><input name=w></div></body></html>`
	o2 := newFormOwn(mustParseHTML(t, body2), []byte(body2))
	if o2.nForms != 0 || o2.ptrDone {
		t.Errorf("没有表单的页面不该扫: %+v", o2)
	}
}

// 失败保险: 扫出来的表单数和文档里的对不上, 就一个都不补。
func TestPointerPassFailsSafeOnOrdinalMismatch(t *testing.T) {
	body := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	o := newFormOwn(mustParseHTML(t, body), []byte(body))
	if got := o.pointerControls(o.forms[0]); len(got) != 1 {
		t.Fatalf("基线: 应补到 z, 实际 %v", got)
	}
	o2 := newFormOwn(mustParseHTML(t, body), []byte(body))
	o2.nForms++ // 模拟"文档里的表单数和词法扫描对不上"
	if got := o2.pointerControls(o2.forms[0]); got != nil {
		t.Errorf("序号对不上时不该补任何东西, 实际 %v", got)
	}
}

// 词法扫描只处理 maxOwnPassBytes 以内的页面: 超过就不扫 (而不是扫一半), 最坏只是少了这项补全。
func TestPointerPassSkippedOnHugePage(t *testing.T) {
	small := `<table><form action="/c" method=post><tr><td><input name=z></td></tr></form></table>`
	if f := fieldsOf(guardForms(t, small), "https://ex.com/c"); f["z"] == "" {
		t.Fatalf("基线: 小页面应补到 z, 实际 %v", f)
	}
	huge := small + "<!--" + strings.Repeat("x", maxOwnPassBytes) + "-->"
	if f := fieldsOf(guardForms(t, huge), "https://ex.com/c"); len(f) != 0 {
		t.Errorf("超过 maxOwnPassBytes 的页面不该做指针补全, 实际 %v", f)
	}
}

// 解析器会忽略指针非空时的嵌套 <form> (浏览器也这样): 第二个 form 不算一个表单, 它里面的控件归第一个。
// 词法扫描要照这个规则数表单, 否则序号对不上, 表格布局里的字段又丢回去。
func TestPointerPassIgnoresNestedFormTag(t *testing.T) {
	info := guardForms(t, `<table><form action="/a" method=post><tr><td><form action="/b" method=post><input name=n></td></tr></form></table>`)
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/a" {
		t.Fatalf("嵌套的 <form> 应被忽略, 实际 %v", formActions(info))
	}
	if _, has := info.Forms[0].Fields["n"]; !has {
		t.Errorf("n 应归第一个表单, 实际 %v", info.Forms[0].Fields)
	}
}

// 补进来的字段有上限, 表单自己的后代字段一个不砍 (大表单不能因为这条上限少字段)。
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
		t.Errorf("后代字段应全留 (%d), 且已满的表单不再补, 实际 %d", maxFieldsPerForm+20, len(f))
	}

	var c strings.Builder
	c.WriteString(`<form id=F action="/c" method=post><input name=own></form>`)
	for i := 0; i < maxFieldsPerForm+30; i++ {
		fmt.Fprintf(&c, `<input name=extra%d form=F>`, i)
	}
	f = fieldsOf(guardForms(t, c.String()), "https://ex.com/c")
	if len(f) != maxFieldsPerForm {
		t.Errorf("补进来的字段应封顶到 %d 个, 实际 %d", maxFieldsPerForm, len(f))
	}
}

// 补进来的删除类提交按钮同样要计入: 表格布局表单唯一的提交是 Delete, 补出字段之后绝不能因此开始探测它。
func TestPointerOwnedDestructiveSubmitStillDropsForm(t *testing.T) {
	info := guardForms(t, `<table><form action="/c" method=post><tr><td><input name=z></td><td><input type=submit value="Delete"></td></tr></form></table>`)
	if len(info.Forms) != 0 {
		t.Errorf("表格布局里唯一的提交是 Delete, 应被丢弃, 实际 %v", formActions(info))
	}
	info = guardForms(t, `<input type=submit form=F value="Sign out"><form id=F action="/c" method=post><input name=z></form>`)
	if len(info.Forms) != 0 {
		t.Errorf("form= 指过来的唯一提交是 Sign out, 应被丢弃, 实际 %v", formActions(info))
	}
}

// 端到端: 真实抓取之后, 这两类表单的 POST 注入点被登记 (以前一个都没有)。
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
			t.Errorf("缺少注入点 %q, 实际:\n%s", want, keys)
		}
	}
}
