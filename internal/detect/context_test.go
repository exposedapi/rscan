package detect

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

const mark = "ZXQ7K2M9"

// BS 是反斜杠, 用拼接方式写以避免源码层面的转义歧义。
var BS = "\x5c"

func ctxOf(t *testing.T, body string) model.Context {
	t.Helper()
	offs := FindAll(body, mark)
	if len(offs) != 1 {
		t.Fatalf("期望恰好 1 个落点, 实际 %d 个; body=%q", len(offs), body)
	}
	refs := Analyze(body, offs)
	if len(refs) != 1 {
		t.Fatalf("Analyze 返回 %d 条, 期望 1 条; body=%q", len(refs), body)
	}
	return refs[0].Context
}

func TestContextClassification(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{"HTML 文本节点", "<div>" + mark + "</div>", model.CtxHTMLText},
		{"双引号属性", "<a title=" + q(mark) + ">x</a>", model.CtxAttrDouble},
		{"单引号属性", "<a title='" + mark + "'>x</a>", model.CtxAttrSingle},
		{"无引号属性", "<a title=" + mark + ">x</a>", model.CtxAttrUnquoted},
		{"URL 属性 href", "<a href=" + q(mark) + ">x</a>", model.CtxURLAttr},
		{"URL 属性 iframe src", "<iframe src=" + q(mark) + "></iframe>", model.CtxURLAttr},
		// script[src] 不在名单里: javascript: 伪协议在那儿不执行
		{"script src 降级", "<script src=" + q(mark) + "></script>", model.CtxAttrDouble},
		{"事件处理器", "<a onclick=" + q(mark) + ">x</a>", model.CtxEventHandler},
		{"属性名位置", "<a " + mark + "=1>x</a>", model.CtxAttrName},
		{"标签名位置", "<" + mark + ">", model.CtxTagName},
		{"HTML 注释", "<!-- " + mark + " -->", model.CtxHTMLComment},
		{"textarea 原文区", "<textarea>" + mark + "</textarea>", model.CtxRCDATA},
		{"title 原文区", "<title>" + mark + "</title>", model.CtxRCDATA},
		{"style 块", "<style>a{color:" + mark + "}</style>", model.CtxStyleBlock},
		{"JS 双引号串", "<script>var a=" + q(mark) + ";</script>", model.CtxScriptString},
		{"JS 单引号串", "<script>var a='" + mark + "';</script>", model.CtxScriptString},
		{"JS 模板串", "<script>var a=`" + mark + "`;</script>", model.CtxScriptTmpl},
		{"JS 裸代码块", "<script>foo(" + mark + ");</script>", model.CtxScriptBlock},
		{"JS 行注释", "<script>// " + mark + "\nvar a=1;</script>", model.CtxScriptComment},
		{"JS 块注释", "<script>/* " + mark + " */var a=1;</script>", model.CtxScriptComment},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("上下文判定错误\n  body = %s\n  want = %s\n  got  = %s", c.body, c.want, got)
			}
		})
	}
}

func q(s string) string { return "\"" + s + "\"" }

// TestEndTagDoesNotReenterRawText 覆盖一个真实会踩的坑:
// </script> 之后必须回到普通 HTML 文本, 而不是被当成再次进入脚本区。
func TestEndTagDoesNotReenterRawText(t *testing.T) {
	body := "<script>var a=1;</script><div>" + mark + "</div>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("闭合脚本后应回到 HTML 文本, 实际 %s", got)
	}
}

// TestDoctypeNotTreatedAsComment 覆盖 <!DOCTYPE> 与 <!-- --> 结束条件不同的问题。
func TestDoctypeNotTreatedAsComment(t *testing.T) {
	body := "<!DOCTYPE html><html><body><p>" + mark + "</p></body></html>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("DOCTYPE 后应回到 HTML 文本, 实际 %s", got)
	}
}

// TestScriptCloseInsideJSString 是 XSS 里非常关键的一条:
// 即使反射点在 JS 字符串内, </script> 依然会终结脚本块。
// 只做 JS 字符串转义、不过滤 </script 的后端会在这里被打穿。
func TestScriptCloseInsideJSString(t *testing.T) {
	body := "<script>var a=\"</script><div>" + mark + "</div>\";</script>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("字符串内的 </script> 应终结脚本块, 实际 %s", got)
	}
}

// TestEscapedQuoteInJSString 验证反斜杠转义不会让状态机提前退出字符串。
func TestEscapedQuoteInJSString(t *testing.T) {
	body := "<script>var a=\"x" + BS + "\"" + mark + "\";</script>"
	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("被转义的引号不应结束字符串, 实际 %s", got)
	}
}

// TestMultipleReflections 验证单次遍历能正确给出多个落点各自的上下文。
func TestMultipleReflections(t *testing.T) {
	body := "<div>" + mark + "</div><a href=" + q(mark) + ">x</a><script>var v='" + mark + "';</script>"
	offs := FindAll(body, mark)
	if len(offs) != 3 {
		t.Fatalf("期望 3 个落点, 实际 %d", len(offs))
	}
	refs := Analyze(body, offs)
	if len(refs) != 3 {
		t.Fatalf("Analyze 返回 %d 条, 期望 3 条", len(refs))
	}
	want := []model.Context{model.CtxHTMLText, model.CtxURLAttr, model.CtxScriptString}
	for i, w := range want {
		if refs[i].Context != w {
			t.Errorf("第 %d 个落点: want %s, got %s (snippet=%q)", i, w, refs[i].Context, refs[i].Snippet)
		}
	}
}

// TestSnippetCaptured 验证报告取证片段确实包含落点本身。
func TestSnippetCaptured(t *testing.T) {
	body := strings.Repeat("A", 200) + "<div>" + mark + "</div>" + strings.Repeat("B", 200)
	refs := Analyze(body, FindAll(body, mark))
	if len(refs) != 1 || !strings.Contains(refs[0].Snippet, mark) {
		t.Fatalf("取证片段未包含落点: %+v", refs)
	}
}

// TestURLAttrRequiresValueStart 覆盖一次真实的误报。
//
// javascript: 伪协议必须占据整个 URL 才生效。落在路径中间时,
// href="/assets/doc/merkblatt_javascript:alert(1).pdf" 只是一个坏掉的相对路径,
// 不会执行任何东西。不做这个判断, 扫描器会报出一片打不通的 URL 属性漏洞 ——
// 而这种"文件名里带参数"的写法在真实站点上非常普遍。
func TestURLAttrRequiresValueStart(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{"值开头的双引号 href", `<a href="` + mark + `">x</a>`, model.CtxURLAttr},
		{"值开头的单引号 href", `<a href='` + mark + `'>x</a>`, model.CtxURLAttr},
		{"值开头的无引号 href", `<a href=` + mark + `>x</a>`, model.CtxURLAttr},
		{"值开头的 iframe src", `<iframe src="` + mark + `">`, model.CtxURLAttr},
		{"值开头的 form action", `<form action="` + mark + `">`, model.CtxURLAttr},

		// 元素不对的一律降级。这几条是拿一次误报换来的:
		// 原来只看属性名, 于是 <img src> 也被报成"可用 javascript: 伪协议"。
		// 实测 api-se2.editor.example.com 的 thumb 参数正是落在 <img src> 里,
		// 而 javascript: 在那儿任何现代浏览器都不执行。
		// 同一个端点上的 url 参数落在 <a href> 里, 那条才是真的。
		{"img src 降级", `<img src="` + mark + `">`, model.CtxAttrDouble},
		{"video poster 降级", `<video poster="` + mark + `">`, model.CtxAttrDouble},
		{"object data 降级", `<object data="` + mark + `">`, model.CtxAttrDouble},
		{"link href 降级", `<link href="` + mark + `">`, model.CtxAttrDouble},
		{"a ping 降级", `<a ping="` + mark + `">x</a>`, model.CtxAttrDouble},

		{"路径中间的 href", `<a href="/doc/merkblatt_` + mark + `.pdf">x</a>`, model.CtxAttrDouble},
		{"查询串里的 href", `<a href="/search?q=` + mark + `">x</a>`, model.CtxAttrDouble},
		{"路径中间的单引号 href", `<a href='/a/` + mark + `/b'>x</a>`, model.CtxAttrSingle},
		{"路径中间的无引号 src", `<img src=/a/` + mark + `.png>`, model.CtxAttrUnquoted},
		{"路径中间的 iframe src", `<iframe src="/a/` + mark + `">`, model.CtxAttrDouble},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("上下文判定错误\n  body = %s\n  want = %s\n  got  = %s", c.body, c.want, got)
			}
		})
	}
}

// TestNonURLAttrUnaffected 验证普通属性不受这条规则影响。
func TestNonURLAttrUnaffected(t *testing.T) {
	if got := ctxOf(t, `<a title="prefix `+mark+`">x</a>`); got != model.CtxAttrDouble {
		t.Errorf("普通属性中间的落点应为双引号属性, 实际 %s", got)
	}
	if got := ctxOf(t, `<a onclick="f('`+mark+`')">x</a>`); got != model.CtxEventHandler {
		t.Errorf("事件处理器不论落在哪里都是可执行上下文, 实际 %s", got)
	}
}

// 真实站点上的原样片段: 同一个端点、两个参数、两种结论。
//
// api-se2.editor.example.com/1/Template.nhn 把 url 参数填进 <a href>,
// 把 thumb 参数填进 <img src>。原来只看属性名, 两个都报成
// "可用 javascript: 伪协议" 的高危 —— 而 img 那条是打不通的。
//
// 这个端点还有一个特点让它特别能暴露问题: 它把 < > " ' & 全部实体编码,
// 所以伪协议是唯一的出路。判错了就是一条纯粹的假高危, 没有别的路能兜底。
func TestNaverEditorTemplateRealSnippet(t *testing.T) {
	const snippet = `<div style="float:left; width:120px;">` +
		`<a href="%s" target="_blank">` +
		`<img src="%s" alt="f" width="120" height="150" border="0"></a></div>`

	// url 落在 a[href]: 真的, 点一下就执行
	inHref := strings.Replace(snippet, "%s", mark, 1)
	inHref = strings.Replace(inHref, "%s", "https://x/y.jpg", 1)
	if got := ctxOf(t, inHref); got != model.CtxURLAttr {
		t.Errorf("a[href] 应判为 URL 属性, 实际 %s", got)
	}

	// thumb 落在 img[src]: 打不通, 必须降级
	inImg := strings.Replace(snippet, "%s", "https://people.search.example.com/", 1)
	inImg = strings.Replace(inImg, "%s", mark, 1)
	if got := ctxOf(t, inImg); got == model.CtxURLAttr {
		t.Errorf("img[src] 不该判为 URL 属性 —— javascript: 在那儿不执行")
	}
}

// 名单里的组合一个都不能少, 免得改动时手抖删掉真能打的那几个。
func TestURLAttrExecWhitelistCoversKnownExecutors(t *testing.T) {
	for _, want := range []string{
		"a|href", "area|href", "form|action",
		"button|formaction", "input|formaction", "iframe|src",
	} {
		if !urlAttrExec[want] {
			t.Errorf("%s 能执行伪协议, 却不在名单里", want)
		}
	}
	// 实测确认不执行的一个都不能混进来
	for _, bad := range []string{
		"img|src", "script|src", "link|href", "object|data",
		"embed|src", "video|poster", "body|background", "a|ping",
	} {
		if urlAttrExec[bad] {
			t.Errorf("%s 里的 javascript: 不执行, 不该在名单里", bad)
		}
	}
}
