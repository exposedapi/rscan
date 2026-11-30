package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// fakeCS 模拟某种过滤策略下的字符存活情况。
type fakeCS struct{ allowed map[byte]bool }

func (f fakeCS) Allows(cs ...byte) bool {
	for _, c := range cs {
		if !f.allowed[c] {
			return false
		}
	}
	return true
}

// allowAll 直接从探针的字符集派生, 不再手写列表。
// 手写的话两边会悄悄脱节: 探针加了新字符而这里没跟上,
// 依赖该字符的模板在测试里就永远选不中, 而测试还是绿的。
func allowAll() fakeCS {
	m := map[byte]bool{}
	for _, c := range detect.SpecialChars() {
		m[c] = true
	}
	return fakeCS{allowed: m}
}

func (f fakeCS) without(cs ...byte) fakeCS {
	m := map[byte]bool{}
	for k, v := range f.allowed {
		m[k] = v
	}
	for _, c := range cs {
		delete(m, c)
	}
	return fakeCS{allowed: m}
}

func names(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Name
	}
	return out
}

func TestTokenIsNumeric(t *testing.T) {
	for i := 0; i < 500; i++ {
		tok := NewToken()
		if len(tok) != 9 {
			t.Fatalf("令牌应为 9 位, 实际 %q", tok)
		}
		for _, c := range tok {
			if c < '0' || c > '9' {
				t.Fatalf("令牌必须是纯数字, 否则 alert() 里要加引号: %q", tok)
			}
		}
		if tok[0] == '0' {
			t.Fatalf("令牌不应有前导零, 否则可能被当作八进制: %q", tok)
		}
	}
}

// TestHTMLTextNoFilter: 完全不过滤时, 首选应当是自动触发且通用的 svg onload。
func TestHTMLTextNoFilter(t *testing.T) {
	cands := Select(model.CtxHTMLText, 0, "", allowAll(), 0)
	if len(cands) == 0 {
		t.Fatal("无过滤时应当选出 payload")
	}
	if cands[0].Name != "html-svg-onload" {
		t.Errorf("首选应为 html-svg-onload, 实际顺序 %v", names(cands))
	}
	if !strings.Contains(cands[0].Value, cands[0].Token) {
		t.Error("渲染后的 payload 必须包含令牌")
	}
	if strings.Contains(cands[0].Value, phToken) {
		t.Error("占位符未被替换")
	}
	for _, c := range cands {
		if strings.Contains(c.Value, phQuote) || strings.Contains(c.Value, phTag) {
			t.Errorf("%s 仍残留占位符: %q", c.Name, c.Value)
		}
	}
}

// TestHTMLEscapedYieldsNothing: 规范的 HTML 实体编码下不应选出任何 payload。
// 这条直接决定了扫描器会不会对做对了防护的页面报误报。
func TestHTMLEscapedYieldsNothing(t *testing.T) {
	cs := allowAll().without(chLT, chGT, chDQ, chSQ, '&')
	for _, ctx := range []model.Context{model.CtxHTMLText, model.CtxAttrDouble, model.CtxAttrSingle} {
		if got := Select(ctx, 0x22, "", cs, 0); len(got) != 0 {
			t.Errorf("上下文 %s 已被正确转义, 不应选出 payload, 实际 %v", ctx, names(got))
		}
	}
}

// TestAttrOnlyAngleBracketsFiltered: 黑名单只删尖括号、放过引号。
// 属性上下文里这依然可以被打穿, 扫描器必须发现它。
func TestAttrOnlyAngleBracketsFiltered(t *testing.T) {
	cs := allowAll().without(chLT, chGT)
	cands := Select(model.CtxAttrDouble, 0x22, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("引号未过滤, 属性上下文应当仍可利用")
	}
	if cands[0].Name != "attr-autofocus" {
		t.Errorf("首选应为无需尖括号的 attr-autofocus, 实际 %v", names(cands))
	}
	v := cands[0].Value
	if strings.ContainsAny(v, "<>") {
		t.Errorf("选出的 payload 不应含尖括号: %q", v)
	}
	if !strings.HasPrefix(v, "\"") {
		t.Errorf("双引号属性的逃逸应以双引号开头: %q", v)
	}
	if !cands[0].Auto {
		t.Error("autofocus 属于自动触发")
	}
}

// TestQuoteSubstitution: 单双引号属性各自使用正确的闭合字符。
func TestQuoteSubstitution(t *testing.T) {
	sq := Select(model.CtxAttrSingle, 0x27, "", allowAll(), 1)
	if len(sq) == 0 || !strings.HasPrefix(sq[0].Value, "'") {
		t.Errorf("单引号属性应以单引号闭合: %+v", sq)
	}
	dq := Select(model.CtxAttrDouble, 0x22, "", allowAll(), 1)
	if len(dq) == 0 || !strings.HasPrefix(dq[0].Value, "\"") {
		t.Errorf("双引号属性应以双引号闭合: %+v", dq)
	}
	uq := Select(model.CtxAttrUnquoted, 0, "", allowAll(), 1)
	if len(uq) == 0 || !strings.HasPrefix(uq[0].Value, ">") {
		t.Errorf("无引号属性不需闭合引号, 应直接闭合标签: %+v", uq)
	}
}

// TestJSStringEscapedButScriptTagAllowed 是最有价值的一条用例。
// 后端老老实实对 JS 字符串做了反斜杠转义, 却忘了处理 </script>,
// 这时引号用不了, 但闭合脚本块依然能打通。
func TestJSStringEscapedButScriptTagAllowed(t *testing.T) {
	cs := allowAll().without(chDQ, chSQ, chBT)
	cands := Select(model.CtxScriptString, 0x22, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("引号被转义但 </script> 未过滤时, 仍应选出 payload")
	}
	if cands[0].Name != "js-close-script" {
		t.Errorf("应选中 js-close-script, 实际 %v", names(cands))
	}
	if !strings.HasPrefix(cands[0].Value, "</script>") {
		t.Errorf("payload 应以闭合脚本标签开头: %q", cands[0].Value)
	}
}

// TestJSTemplateSubstitution: 模板字符串里无需任何引号即可执行。
func TestJSTemplateSubstitution(t *testing.T) {
	cs := allowAll().without(chDQ, chSQ, chBT, chLT, chGT)
	cands := Select(model.CtxScriptTmpl, 0x60, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("模板字符串插值不依赖引号, 应当选出 payload")
	}
	if cands[0].Name != "js-template-subst" {
		t.Errorf("应选中 js-template-subst, 实际 %v", names(cands))
	}
	if !strings.HasPrefix(cands[0].Value, "${") {
		t.Errorf("payload 应为插值形式: %q", cands[0].Value)
	}
}

// TestRCDATATagSubstitution: 原文区必须闭合正确的宿主标签。
func TestRCDATATagSubstitution(t *testing.T) {
	cands := Select(model.CtxRCDATA, 0, "textarea", allowAll(), 1)
	if len(cands) == 0 || !strings.HasPrefix(cands[0].Value, "</textarea>") {
		t.Fatalf("textarea 内应闭合 textarea: %+v", cands)
	}
	cands = Select(model.CtxRCDATA, 0, "title", allowAll(), 1)
	if len(cands) == 0 || !strings.HasPrefix(cands[0].Value, "</title>") {
		t.Fatalf("title 内应闭合 title: %+v", cands)
	}
}

// TestAutoFirst: 可自动触发的排在需要交互的前面。
func TestAutoFirst(t *testing.T) {
	cands := Select(model.CtxURLAttr, 0x22, "", allowAll(), 0)
	seenManual := false
	for _, c := range cands {
		if !c.Auto {
			seenManual = true
		} else if seenManual {
			t.Errorf("自动触发的 %s 排在了需交互的 payload 之后: %v", c.Name, names(cands))
		}
	}
}

// TestLimitRespected: 请求预算靠这个上限控制。
func TestLimitRespected(t *testing.T) {
	if got := Select(model.CtxHTMLText, 0, "", allowAll(), 2); len(got) != 2 {
		t.Errorf("limit=2 应返回 2 条, 实际 %d", len(got))
	}
}

// TestEveryContextCovered: 每一种可利用的上下文都必须至少有一条模板。
func TestEveryContextCovered(t *testing.T) {
	cov := ContextsCovered()
	want := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxAttrDouble, model.CtxAttrSingle,
		model.CtxAttrUnquoted, model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
		model.CtxEventHandler, model.CtxScriptString, model.CtxScriptTmpl,
		model.CtxScriptBlock, model.CtxScriptComment, model.CtxStyleBlock, model.CtxRCDATA,
	}
	for _, c := range want {
		if cov[c] == 0 {
			t.Errorf("上下文 %s 没有任何 payload 模板覆盖", c)
		}
	}
}

// TestEveryRequiredCharIsProbed 是一条不变式测试。
//
// payload 模板里写的每一个"必须存活的字符", 探针都必须实际探测过。
// 要求一个没被探测的字符, Allows 会永远返回 false, 该模板于是永远选不中 ——
// 而且完全没有任何报错, 表现为"扫描器就是发现不了"。
// 这个坑真实踩过: 绕过层模板要求逗号, 而逗号当时不在探针字符集里,
// 结果整层模板形同虚设。
func TestEveryRequiredCharIsProbed(t *testing.T) {
	probed := map[byte]bool{}
	for _, c := range detect.SpecialChars() {
		probed[c] = true
	}
	for i := range templates {
		tpl := &templates[i]
		for _, c := range tpl.Requires {
			if !probed[c] {
				t.Errorf("模板 %s 要求字符 %q, 但探针没有探测它; 该模板将永远无法被选中",
					tpl.Name, string(c))
			}
		}
	}
}

// TestEvasiveTierCoversMainContexts 验证绕过层覆盖了主要上下文。
func TestEvasiveTierCoversMainContexts(t *testing.T) {
	covered := map[model.Context]bool{}
	for i := range templates {
		if templates[i].Tier != TierEvasive {
			continue
		}
		for _, c := range templates[i].Contexts {
			covered[c] = true
		}
	}
	for _, want := range []model.Context{
		model.CtxHTMLText, model.CtxScriptString, model.CtxScriptBlock,
		model.CtxScriptTmpl, model.CtxAttrDouble, model.CtxRCDATA,
	} {
		if !covered[want] {
			t.Errorf("绕过层没有覆盖上下文 %s", want)
		}
	}
	if CountTier(TierEvasive) == 0 {
		t.Fatal("绕过层不应为空")
	}
}

// TestEvasivePayloadHidesKeyword 验证绕过层的载荷里看不到关键字。
// 这正是它能穿过按特征匹配的 WAF 的原因。
func TestEvasivePayloadHidesKeyword(t *testing.T) {
	cands := SelectTier(model.CtxScriptString, 0x22, "", allowAll(), 5, TierEvasive)
	if len(cands) == 0 {
		t.Fatal("脚本字符串上下文应当有绕过层 payload")
	}
	c := cands[0]
	if strings.Contains(c.Value, "alert") {
		t.Errorf("绕过层载荷不应出现 alert 字样: %s", c.Value)
	}
	if !strings.Contains(c.Value, "base64,") {
		t.Errorf("绕过层载荷应当是 base64 形态: %s", c.Value)
	}
	if c.Locator == c.Token {
		t.Error("编码类载荷的定位串不能是令牌本身, 令牌在明文里不存在")
	}
	if !strings.HasPrefix(c.Locator, "import(") {
		t.Errorf("定位串应当从 import 开始, 这样落点才处在裸 JS 位置: %q", c.Locator)
	}
	if !strings.Contains(c.Value, c.Locator) {
		t.Error("定位串必须是载荷的一部分")
	}
}

// TestDirectTierIsDefault 验证默认只用直白写法。
func TestDirectTierIsDefault(t *testing.T) {
	cands := Select(model.CtxScriptString, 0x22, "", allowAll(), 10)
	for _, c := range cands {
		if c.Tier != TierDirect {
			t.Errorf("默认选型不应包含绕过层模板: %s", c.Name)
		}
		if c.Locator != c.Token {
			t.Errorf("直白写法的定位串应当就是令牌: %s", c.Name)
		}
	}
}

// TestCleanTokenAvoidsBase64Specials 验证令牌编码后不含加号和斜杠,
// 这样绕过层模板的所需字符集才是确定的。
func TestCleanTokenAvoidsBase64Specials(t *testing.T) {
	for i := 0; i < 300; i++ {
		b := scriptB64(cleanToken())
		if strings.ContainsAny(b, "+/") {
			t.Fatalf("base64 中不应出现加号或斜杠: %s", b)
		}
	}
}

// 正则字面量里不能直接执行代码 —— 必须先有斜杠把正则闭掉。
//
// 这条守的是修正则词法时差点造出的新误报: 裸代码那档有条 js-bare 模板
// 只要 ( ) ; 三个字符就判可行, 载荷是 ;alert(1);。可同样这三个字符落在
// 正则字面量里只是正则源码, 一行都不会执行。当时一度想把正则归进裸代码,
// 那样等于把一个误报换成另一个误报。
func TestRegexContextRequiresClosingSlash(t *testing.T) {
	// 有括号分号但没有斜杠: 打不通
	noSlash := allowAll().without('/')
	if Feasible(model.CtxScriptRegex, 0, noSlash) {
		t.Error("斜杠被过滤时正则字面量不该判成可利用 —— 闭不掉正则就接不上语句")
	}

	// 斜杠活着: 才谈得上打通
	if !Feasible(model.CtxScriptRegex, 0, allowAll()) {
		t.Error("斜杠和括号分号都在时应当判成可利用")
	}

	// 选出来的载荷必须真的先闭合正则
	for _, c := range Select(model.CtxScriptRegex, 0, "", allowAll(), 0) {
		if len(c.Value) == 0 {
			continue
		}
		if c.Name == "js-close-script" {
			continue // 这条靠 </script> 整个结束脚本块, 不需要闭正则
		}
		if c.Value[0] != '/' {
			t.Errorf("模板 %s 没有先闭合正则: %q", c.Name, c.Value)
		}
	}
}

// 裸代码那条模板不该落到正则字面量上。
func TestBareJSTemplateExcludesRegexContext(t *testing.T) {
	for _, c := range Select(model.CtxScriptRegex, 0, "", allowAll(), 0) {
		if c.Name == "js-bare" {
			t.Error("js-bare 直接写语句, 落在正则里不会执行, 不该选中它")
		}
	}
}
