package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// 惰性探针绝不能带上攻击特征。
//
// 这条守的是一次实打实的违规: 结构探测刚做出来时, 探针里带着 <script
// 和 javascript:, 侦察阶段 12 个请求被靶场判定为"带攻击特征"。
// 用户的产品标准写得很清楚 —— 默认不打有害载荷, 否则被 WAF 记上一笔,
// 连找绕过的机会都没了。测试比我先发现这件事。
//
// 特征清单和 recon_test.go 里那份保持一致, 两边都改才算数。
func TestInertFormsCarryNoAttackSignature(t *testing.T) {
	markers := []string{
		"alert(", "onerror=", "onload=", "onfocus=", "onmouseover=",
		"<script", "javascript:", "import(", "eval(",
	}
	ctxs := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxRCDATA,
		model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
		model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
		model.CtxEventHandler, model.CtxStyleBlock,
		model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
		model.CtxScriptBlock, model.CtxScriptComment,
	}
	seen := map[string]bool{}
	for _, c := range ctxs {
		for _, q := range payload.SeqsFor(c) {
			if seen[q] {
				continue
			}
			seen[q] = true
			got := strings.ToLower(inertForm(q))
			for _, m := range markers {
				if strings.Contains(got, m) {
					t.Errorf("序列 %q 的惰性写法 %q 含攻击特征 %q", q, got, m)
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("一个序列都没枚举到, 测试等于没跑")
	}
}

// 惰性写法必须仍然含有被测序列本身, 否则问了等于没问。
func TestInertFormsKeepTheSequence(t *testing.T) {
	for _, q := range []string{
		payload.ScriptClose, payload.SeqSvg, payload.SeqImg,
		payload.SeqOnload, payload.SeqJavaScript, payload.SeqTmplSubst,
	} {
		if !strings.Contains(inertForm(q), q) {
			t.Errorf("序列 %q 的惰性写法 %q 里没有它本身", q, inertForm(q))
		}
	}
}

// 伪协议的惰性写法必须让它失去协议地位。
//
// 标签名靠后缀失效 (<imgzzq 是未知标签), 伪协议靠前缀失效 ——
// 它只有占住值的开头才有意义, 前面垫一段就什么都不是了。
func TestPseudoProtocolInertFormIsPrefixed(t *testing.T) {
	got := inertForm(payload.SeqJavaScript)
	if strings.HasPrefix(got, payload.SeqJavaScript) {
		t.Errorf("伪协议的惰性写法不能以它自己开头, 否则仍然是个协议: %q", got)
	}
}
