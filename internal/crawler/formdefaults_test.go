package crawler

import (
	"bytes"
	"net/url"
	"testing"

	"golang.org/x/net/html"
)

// 这组测试守的是表单默认值向"浏览器真会提交的东西"靠拢: 空 action、下拉框默认、formenctype、method=dialog。

func mustParseHTML(t *testing.T, body string) *html.Node {
	t.Helper()
	doc, err := html.Parse(bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// 空 action 按规范提交到文档自己的地址, 不是 <base href> 指向的地方。
func TestEmptyActionWithBaseSubmitsToDocumentURL(t *testing.T) {
	base, _ := url.Parse("https://ex.com/dir/page.html?x=1")
	for _, body := range []string{
		`<base href="/sub/"><form><input name=q></form>`,
		`<base href="/"><form method=post><input name=q></form>`,
		`<base href="https://ex.com/sub/"><form action=""><input name=q></form>`,
	} {
		info := Extract(base, []byte(body))
		if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/dir/page.html?x=1" {
			t.Errorf("%s: 空 action 应是文档地址, 实际 %v", body, formActions(info))
		}
	}
	// 对照: 非空的相对 action 仍然相对 <base> 解析; 没有 <base> 时空 action 也还是文档地址
	info := Extract(base, []byte(`<base href="/sub/"><form action="go"><input name=q></form>`))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/sub/go" {
		t.Errorf("非空 action 应相对 base 解析, 实际 %v", formActions(info))
	}
	info = Extract(base, []byte(`<form><input name=q></form>`))
	if len(info.Forms) != 1 || info.Forms[0].Action != "https://ex.com/dir/page.html?x=1" {
		t.Errorf("没有 base 时空 action 是文档地址, 实际 %v", formActions(info))
	}
}

// formenctype 顶掉表单自己的 enctype; method=dialog 的表单不登记 (不发请求)。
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
		t.Errorf("原表单 enctype 不变, 实际 %q", enc["https://ex.com/up"])
	}
	if enc["https://ex.com/up2"] != "multipart/form-data" {
		t.Errorf("formenctype 应顶掉变体的 enctype, 实际 %q", enc["https://ex.com/up2"])
	}
	if enc["https://ex.com/up3"] != "application/x-www-form-urlencoded" {
		t.Errorf("没写 formenctype 的变体沿用表单的, 实际 %q", enc["https://ex.com/up3"])
	}
	if _, has := enc["https://ex.com/up4"]; has {
		t.Error("formmethod=dialog 的按钮不发请求, 不该产生变体")
	}
	for _, f := range info.Forms {
		if _, has := f.Fields["ok"]; has {
			t.Errorf("method=dialog 的表单不该登记: %v", formActions(info))
		}
		if _, has := f.Fields["ok2"]; has {
			t.Errorf("method=dialog 的表单不该登记: %v", formActions(info))
		}
	}
	if len(info.Forms) != 4-1 { // /up /up2 /up3
		t.Errorf("应只有 /up 及其两个变体, 实际 %v", formActions(info))
	}
}

// 对照: method=GET/POST/缺省 的表单照常登记, 不会被 dialog 判定误伤。
func TestNonDialogFormsStillRegistered(t *testing.T) {
	info := guardForms(t, `<form><input name=a></form><form method=get><input name=b></form><form method=post><input name=c></form><form method=bogus><input name=d></form>`)
	if len(info.Forms) != 4 {
		t.Errorf("四个表单都应登记, 实际 %v", formActions(info))
	}
}
