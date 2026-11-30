package detect

import (
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// 正则字面量里的引号不是字符串定界符。
//
// 这条守的是一次真实误报。2026-09-23 扫 open.weixin.example.com 的扫码登录页,
// state 参数被报成"高危 / 反射型 / script_comment", 还给出了 */alert(1);/* 这条载荷。
// 实际落点是 JS 字符串 "...&state=<反射点>", 而且 " ' < > \ 全被转义 ——
// 根本闭合不了字符串, 那条载荷只会变成字符串里的一段普通文本。
//
// 跑偏的源头是脚本里这条正则: /['"<>`]|script:/gi 。三种引号齐全,
// 词法器不认识正则字面量, 就把它们当成了字符串定界符, 之后整段脚本的
// 引号奇偶性全反了; 压缩代码没有换行, 后面 "https://..." 里的 //
// 又把状态带进行注释, 一路延续到反射点。
//
// 误报的代价比漏报更直接: 用户拿着这条去提赏金报告, 信誉要掉。
func TestRegexLiteralDoesNotBreakStringTracking(t *testing.T) {
	// 还原真实脚本的形状: 含三种引号的正则, 随后一个含 // 的 URL 字符串,
	// 最后反射点落在一个普通的双引号字符串里。
	body := `<script>` +
		`var l="x";l=l.replace(/['"<>` + "`" + `]|script:/gi,"");` +
		`(new Image).src="https://support.example.com/c";` +
		`t+="&state=` + mark + `";</script>`

	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("落点在 JS 字符串里, 却判成了 %s", got)
	}
}

// 正则里的斜杠不结束正则, 无论它是被转义的还是在字符组里。
func TestRegexSlashHandling(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{
			"转义的斜杠不结束正则",
			`<script>s=s.replace(/data:text` + BS + `/html/gi,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"字符组里的斜杠不结束正则",
			`<script>s=s.replace(/[/"']/g,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"转义的右方括号不结束字符组",
			`<script>s=s.replace(/[` + BS + `]"]/g,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"正则后面的标志位不影响后续解析",
			`<script>s=s.replace(/a/gi,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("判成了 %s, 期望 %s", got, c.want)
			}
		})
	}
}

// 除号不能被当成正则开头。
//
// 认错方向同样有害: 把除号当正则会一路吞到下一个斜杠,
// 中间那段真正的代码和字符串就全丢了。判据只能看前一个有意义的 token。
func TestDivisionIsNotMistakenForRegex(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{
			"标识符后面的斜杠是除号",
			`<script>var r=a/b;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"右括号后面的斜杠是除号",
			`<script>var r=(a+b)/2;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"数字后面的斜杠是除号",
			`<script>var r=100/4;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"右方括号后面的斜杠是除号",
			`<script>var r=x[0]/2;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("判成了 %s, 期望 %s", got, c.want)
			}
		})
	}
}

// 关键字后面的斜杠是正则, 不是除号。
func TestKeywordBeforeRegex(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"return", `<script>function f(){return /['"]/.test(x)};t="` + mark + `";</script>`},
		{"typeof", `<script>if(typeof /['"]/==="object"){};t="` + mark + `";</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptString {
				t.Errorf("判成了 %s, 期望 %s", got, model.CtxScriptString)
			}
		})
	}
}

// 落在正则字面量里要单独成一档, 既不是字符串也不是裸代码。
//
// 归进裸代码会造出新的误报: 裸代码那档有条模板只要 ( ) ; 就判可行, 载荷是
// ;alert(1); —— 可这几个字符落在正则里只是正则源码, 一行都不会执行。
// 归进字符串同样不对, 它会建议用引号闭合, 而正则的定界符是斜杠。
// 正则自己一档, 需求才写得准: 必须有斜杠把正则闭掉, 才谈得上接语句。
func TestReflectionInsideRegexLiteral(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"正则主体", `<script>var re=/^` + mark + `$/;</script>`},
		{"正则字符组内", `<script>var re=/[` + mark + `]/g;</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptRegex {
				t.Errorf("落点在正则字面量里, 判成了 %s", got)
			}
		})
	}
}

// 真注释还要认得出来 —— 别为了修误报把这条能力砍掉。
func TestRealCommentsStillDetected(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"块注释", `<script>var a=1;/* ` + mark + ` */var b=2;</script>`},
		{"行注释", "<script>var a=1;// " + mark + "\nvar b=2;</script>"},
		{"正则之后的块注释", `<script>s.replace(/['"]/g,"");/* ` + mark + ` */</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptComment {
				t.Errorf("判成了 %s, 期望 %s", got, model.CtxScriptComment)
			}
		})
	}
}

// 未闭合的正则遇到换行要就地恢复, 不能把后面整段脚本都拖进去。
//
// 判错方向在所难免, 关键是错误不能无限蔓延。正则不能跨行, 所以换行是道天然的闸门。
func TestUnterminatedRegexRecoversAtNewline(t *testing.T) {
	body := "<script>var a=(/unterminated\nvar t=\"" + mark + "\";</script>"
	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("换行之后应当恢复, 实际判成 %s", got)
	}
}
