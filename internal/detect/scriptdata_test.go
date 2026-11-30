package detect

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestScriptTypeDecidesExecutable 覆盖 type 属性的各种写法。
//
// 判据只有一条: 浏览器会不会执行这个块。会执行的按 JS 解析, 不会的按数据块。
func TestScriptTypeDecidesExecutable(t *testing.T) {
	cases := []struct {
		name string
		open string
		want model.Context
	}{
		{"没有 type", "<script>", model.CtxScriptBlock},
		{"空 type", "<script type=\"\">", model.CtxScriptBlock},
		{"text/javascript", "<script type=\"text/javascript\">", model.CtxScriptBlock},
		{"带 charset 参数", "<script type=\"text/javascript; charset=utf-8\">", model.CtxScriptBlock},
		{"大小写混写", "<script type=\"TEXT/JavaScript\">", model.CtxScriptBlock},
		{"值两侧有空格", "<script type=\" text/javascript \">", model.CtxScriptBlock},
		{"module 是模块脚本", "<script type=\"module\">", model.CtxScriptBlock},
		{"application/javascript", "<script type=\"application/javascript\">", model.CtxScriptBlock},

		{"application/json", "<script type=\"application/json\">", model.CtxScriptData},
		{"ld+json", "<script type=\"application/ld+json\">", model.CtxScriptData},
		{"text/template", "<script type=\"text/template\">", model.CtxScriptData},
		{"单引号写法", "<script type='application/json'>", model.CtxScriptData},
		{"无引号写法", "<script type=application/json>", model.CtxScriptData},
		{"type 在其他属性后面", "<script id=\"state\" type=\"application/json\">", model.CtxScriptData},
		{"type 在其他属性前面", "<script type=\"application/json\" id=\"state\">", model.CtxScriptData},
		{"无值属性不影响", "<script defer type=\"application/json\">", model.CtxScriptData},
		// 重复属性以第一个为准, 和浏览器的词法分析一致。
		{"重复 type 取第一个", "<script type=\"application/json\" type=\"text/javascript\">", model.CtxScriptData},
		{"重复 type 反向", "<script type=\"text/javascript\" type=\"application/json\">", model.CtxScriptBlock},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// 落点前放一个 foo( , 让可执行的块落在裸代码态而不是别的子状态。
			body := c.open + "foo(" + mark + ")</script>"
			if got := ctxOf(t, body); got != c.want {
				t.Errorf("上下文判定错误\n  body = %s\n  want = %s\n  got  = %s", body, c.want, got)
			}
		})
	}
}

// TestJSONDataBlockIsNotScriptComment 是这次修复针对的真实误报。
//
// offer.cyberghostvpn.com 把整页状态塞进 <script type="application/json">,
// 而且用自制编码把 JSON 里的引号全写成 &q; —— 块里一个真正的双引号都没有。
// 按 JS 解析时状态机一路停在裸代码态, 随后 canonicalLink 里 https:// 的双斜杠
// 被当成行注释开头; JSON 又是一整行没有换行, 于是后面几十 KB 全被判成 script_comment,
// 一次报出 29 条建议用 */ 闭合注释的高危 —— 那里既没有注释, 代码也不会执行。
func TestJSONDataBlockIsNotScriptComment(t *testing.T) {
	body := `<script id="serverApp-state" type="application/json">` +
		`{&q;canonicalLink&q;:&q;https://www.example.com/nb&q;,&q;aff_sub&q;:&q;` + mark + `&q;}` +
		`</script>`

	got := ctxOf(t, body)
	if got == model.CtxScriptComment {
		t.Fatalf("JSON 数据块里的 https:// 被当成了行注释, 上下文判成 %s", got)
	}
	if got != model.CtxScriptData {
		t.Errorf("期望 %s, 实际 %s", model.CtxScriptData, got)
	}
}

// TestDataBlockDoesNotLeakIntoNextScript 验证 type 不会带到下一个 script 块。
//
// 不清掉的话, 数据块后面那个真正的裸 JS 反射会被一起降级, 真漏洞就漏了。
func TestDataBlockDoesNotLeakIntoNextScript(t *testing.T) {
	body := `<script type="application/json">{"a":1}</script>` +
		`<script>foo(` + mark + `)</script>`
	if got := ctxOf(t, body); got != model.CtxScriptBlock {
		t.Errorf("数据块之后的普通脚本应按 JS 解析, 实际 %s", got)
	}
}

// TestScriptStillClosesDataBlock 验证数据块唯一的出路仍然成立。
//
// 块里的内容不执行, 但 </script> 照样能提前闭合它, 后面就是普通 HTML 了 ——
// 这正是这个上下文仍需报告的原因。
func TestScriptStillClosesDataBlock(t *testing.T) {
	body := `<script type="application/json">{"a":"</script><div>` + mark + `</div>"}`
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("数据块里的 </script> 应终结该块, 实际 %s", got)
	}
}

// TestDataBlockQuotesCarryNoJSMeaning 验证数据块里的引号不再被当成 JS 字符串定界符。
//
// 合法 JSON 里引号成对, 按 JS 读会把落点判进 script_string, 跟着给出
// "闭合引号即可执行"的建议 —— 而那里根本没有代码会跑。
func TestDataBlockQuotesCarryNoJSMeaning(t *testing.T) {
	body := `<script type="application/ld+json">{"name":"` + mark + `"}</script>`
	if got := ctxOf(t, body); got != model.CtxScriptData {
		t.Errorf("期望 %s, 实际 %s", model.CtxScriptData, got)
	}
}

// TestDataBlockReflectionKeepsScriptTagName 验证落点带着 script 标签名。
//
// 逃逸载荷要靠它拼出 </script>, 标签名丢了就会拼成默认的 </textarea>, 打不开这个块。
func TestDataBlockReflectionKeepsScriptTagName(t *testing.T) {
	body := `<script type="application/json">{"a":"` + mark + `"}</script>`
	refs := Analyze(body, FindAll(body, mark))
	if len(refs) != 1 {
		t.Fatalf("期望 1 条落点, 实际 %d 条", len(refs))
	}
	if !strings.EqualFold(refs[0].TagName, "script") {
		t.Errorf("标签名应为 script, 实际 %q", refs[0].TagName)
	}
}
