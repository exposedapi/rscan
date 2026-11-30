package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// 破坏性意图写在"不是能点的提交控件"的东西上时, 表单也必须被丢掉。
//
// 为什么要这一条: formIsDestructive 原来的第二条判据是 submitTotal > 0 && submitBenign == 0,
// 而 submitTotal 只数"能点的提交按钮"。于是下面四种形状的 submitTotal 恒为 0, 判据永远不成立 ——
// 一张批量删除表单只要把按钮写成 disabled / type=button / 干脆用 <a>, 就会被当成良性表单登记,
// 探测阶段真的往它发 POST, 报文体还带着表单自己那个有效的 CSRF 令牌。
// 2026-10-09 在当时已部署的代码上实测: 四种形状 4/4 全部漏过。
func TestDestructiveIntentWithoutClickableSubmit(t *testing.T) {
	base, _ := url.Parse("http://example.test/admin")

	cases := []struct {
		name   string
		inner  string
		drop   bool
		method string // 空 = post
	}{
		// —— 必须丢弃 ——
		{"disabled 的 submit 删除按钮", `<button type="submit" disabled>Delete selected</button>`, true, ""},
		{"type=button 的删除按钮", `<button type="button">Delete selected</button>`, true, ""},
		{"input type=button 的删除按钮", `<input type="button" value="Delete selected">`, true, ""},
		{"input type=reset 的删除按钮", `<input type="reset" value="Delete all">`, true, ""},
		{"没有按钮, a 标签承载", `<a href="#" class="btn-danger">Delete selected</a>`, true, ""},
		{"没有按钮, role=button 的 div", `<div role="button">清空回收站</div>`, true, ""},
		{"图标 a 标签靠 title", `<a href="#" title="Delete selected">×</a>`, true, ""},
		{"中文 删除所选", `<button type="button">删除所选</button>`, true, ""},
		{"韩文 삭제", `<button type="button">삭제</button>`, true, ""},
		{"大写 DELETE ALL", `<input type="button" value="DELETE ALL">`, true, ""},

		// —— 必须保留 (不许因为这条新判据多丢东西) ——
		{"良性 submit", `<button type="submit">Search</button>`, false, ""},
		{"良性 type=button", `<button type="button">Apply filters</button>`, false, ""},
		{"良性 a 标签", `<a href="/help">Help</a>`, false, ""},
		{"a 标签只有一个字形, 没有 title", `<a href="#">×</a>`, false, ""},
		{"Drop down 不是 drop table", `<button type="button">Drop down</button>`, false, ""},
		{"title 是一句话, 夹带删除词, 但按钮有可见文字", `<button type="button" title="Search or delete filters">Search</button>`, false, ""},
		// GET 表单不看这条证据: 按默认值提交就是一次读, 删不掉东西, 而搜索框上
		// "Remove filter / Clear" 这类按钮极常见 (既有守门 TestBenignFormsKept 里就有这个形状)。
		// 紧挨着的 POST 同形状必须丢 —— 两条放在一起才说明收口收在"动词"上而不是碰巧。
		{"GET + type=button 的 Remove filter: 保留", `<button type="button">Remove filter</button>`, false, "get"},
		{"POST + type=button 的 Remove filter: 丢弃", `<button type="button">Remove filter</button>`, true, "post"},
		{"GET + a 标签 Delete selected: 保留", `<a href="#">Delete selected</a>`, false, "get"},
		// 有能点的提交按钮时, 这条新判据一概不作数 —— 行为与加它之前逐字一致。
		{"Save + 灰着的 Delete: 仍按 Save 保留", `<button type="submit">Save</button><button type="submit" disabled>Delete</button>`, false, ""},
		{"Save + type=button 的 Delete: 仍保留", `<button type="submit">Save</button><button type="button">Delete</button>`, false, ""},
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
			verb := "保留"
			if c.drop {
				verb = "丢弃"
			}
			t.Errorf("%s: 应当%s, 实际 登记=%d 丢弃=%d", c.name, verb, len(info.Forms), info.DroppedForms)
		}
	}
}

// 带 formaction 按钮的表单被判成破坏性时, 整张表单连变体一起都不许登记。
//
// 注意这条测试证明的是"丢得干净"(extractForm 在 formIsDestructive 为真时就 return,
// 根本不会去构造变体), **不是** "证据被 applyOverride 带过去了" —— 后者今天改变不了任何判定,
// 原因见 extractmore.go 里 deadDestructive 那行的注释。把那行删掉这条测试不会红, 这是预期的。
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
		t.Errorf("整张表单 (含 formaction 变体) 都该丢掉, 实际登记了 %d 张: %v", len(info.Forms), acts)
	}
	if info.DroppedForms == 0 {
		t.Error("丢弃要计数, 否则覆盖报告里看不出来")
	}
}

// 这条判据只在"没有能点的提交控件"时才看证据, 所以不该改变任何原有行为。
// 这里直接钉住边界: 有一个能点的良性提交按钮时, 哪怕旁边堆满删除类文字, 也照旧保留。
func TestDeadDestructiveOnlyAppliesWithoutClickableSubmit(t *testing.T) {
	base, _ := url.Parse("http://example.test/admin")
	doc := `<html><body><form method="post" action="/admin/save">` +
		`<input type="text" name="q" value="x">` +
		`<a href="#">Delete selected</a><div role="button">清空</div>` +
		`<input type="button" value="Delete all">` +
		`<button type="submit">Save</button>` + // 唯一能点的提交控件, 良性
		`</form></body></html>`
	info := Extract(base, []byte(doc))
	if len(info.Forms) != 1 {
		t.Fatalf("有能点的良性提交按钮时必须保留, 实际 登记=%d 丢弃=%d", len(info.Forms), info.DroppedForms)
	}
	if !strings.Contains(strings.Join(info.Forms[0].Order, ","), "q") {
		t.Errorf("字段应当还在: %v", info.Forms[0].Order)
	}
}
