package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// seqCS 是带序列判断能力的字符集, 用来模拟"逐字符都活着但整串被拦"的防护。
type seqCS struct {
	fakeCS
	blocked map[string]bool
}

func (c seqCS) AllowsSeq(seq string) bool { return !c.blocked[seq] }

// 逐个字符都活着, 不等于它们连起来也活着。
//
// 这条守的是一次真实误报。2026-09-23 扫 cafe.example.com 的 OpenerRedirect,
// 参数被拼进 var resultUrl = "<反射点>"; 引号和反斜杠都转义了,
// 唯一的出路是 </script> 把脚本块整个闭掉。而 < > / 逐个探测全部存活,
// 于是判成高危可利用。
//
// 真发过去才发现服务端专门盯着 </script 这一串: 一出现就把 < 转成 &lt;,
// 大小写、空格、斜杠、制表符各种变体统统拦下。那条"高危"根本打不通。
//
// 字符探针天生看不见这件事 —— 它在每个字符之间插了定界符,
// 那几个字符从来没有相邻出现过。
func TestScriptCloseSequenceGatesFeasibility(t *testing.T) {
	// 脚本字符串, 引号和反斜杠被转义, 只剩 </script> 这一条路
	cs := seqCS{fakeCS: allowAll().without('"', 0x27, 0x5c), blocked: map[string]bool{}}

	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Fatal("序列没被拦时应当判成可利用 —— </script> 这条路是通的")
	}

	cs.blocked[ScriptClose] = true
	if Feasible(model.CtxScriptString, '"', cs) {
		t.Error("</script 被整串拦下, 引号又出不去, 这里不该再判成可利用")
	}
}

// 引号没被转义时不该受这个序列影响 —— 闭合引号就够了, 犯不着动脚本块。
func TestSequenceBlockDoesNotAffectOtherEscapeRoutes(t *testing.T) {
	cs := seqCS{fakeCS: allowAll(), blocked: map[string]bool{ScriptClose: true}}
	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Error("引号还活着时闭合引号就能出去, 不该因为 </script 被拦就判成打不通")
	}
	// 选出来的载荷里不该再有依赖该序列的那条
	for _, c := range Select(model.CtxScriptString, '"', "", cs, 0) {
		if c.Name == "js-close-script" {
			t.Error("</script 被拦时不该再推荐 js-close-script")
		}
	}
}

// 不支持序列判断的字符集要按老行为走, 不能因为问不到就把结论判没了。
//
// 语气和字符判定相反, 是刻意的: 字符问不出结论时返回 false (保守, 不凭空
// claim 可利用); 而序列默认根本不问, 一律返回 false 会把一整类真漏洞连坐掉。
func TestPlainCharSetKeepsOldBehaviour(t *testing.T) {
	cs := allowAll().without('"', 0x27, 0x5c)
	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Error("不带序列能力的字符集应当维持原来的判定")
	}
}

// 载荷里出现的结构片段, 必须都声明成序列需求。
//
// 漏标一条就白改: 依赖它的那条模板会绕过确认继续成立, 而它和已标的那条
// 往往走的是同一扇门。实测过 —— 只标了 js-close-script, 结果 js-close-import-b64
// 顶了上来, 两条都靠 </script 闭合脚本块, 门关着谁也过不去。
func TestPayloadBodiesDeclareTheirSequences(t *testing.T) {
	all := []string{
		ScriptClose, SeqSvg, SeqImg, SeqDetails,
		SeqOnload, SeqOnerror, SeqOntoggle, SeqOnfocus, SeqAutofocus,
		SeqOnmouse, SeqJavaScript, SeqTmplSubst,
	}
	for i := range templates {
		t2 := &templates[i]
		declared := map[string]bool{}
		for _, q := range t2.RequiresSeqs {
			declared[q] = true
		}
		for _, q := range all {
			if !strings.Contains(t2.Body, q) {
				continue
			}
			if !declared[q] {
				t.Errorf("模板 %s 的载荷含 %q, 却没声明成序列需求", t2.Name, q)
			}
		}
	}
}

// 每个上下文都要能列出它可能用到的序列, 供确认探针一次问清。
func TestSeqsForCoversEachContext(t *testing.T) {
	cases := map[model.Context][]string{
		model.CtxHTMLText:     {SeqSvg, SeqOnload, ScriptClose},
		model.CtxAttrDouble:   {SeqSvg, SeqOnload},
		model.CtxURLAttr:      {SeqJavaScript},
		model.CtxScriptString: {ScriptClose},
		model.CtxScriptTmpl:   {SeqTmplSubst},
	}
	for ctx, want := range cases {
		got := map[string]bool{}
		for _, q := range SeqsFor(ctx) {
			got[q] = true
		}
		for _, q := range want {
			if !got[q] {
				t.Errorf("上下文 %s 应当包含序列 %q, 实际 %v", ctx, q, SeqsFor(ctx))
			}
		}
	}
	// 没有模板的上下文不该凭空冒出序列
	if n := len(SeqsFor(model.Context("nonexistent"))); n != 0 {
		t.Errorf("未知上下文不该有序列需求, 实际 %d 条", n)
	}
}

// 判定和选型必须永远一致。
//
// 这条是补上一处自找的麻烦: 序列检查最初只加进了 SelectTier, 忘了 FeasibleTier ——
// 它有自己的一套循环。结果是判定说"能打通", 选型却一条载荷都给不出,
// 报告里就会出现一条没有任何可用载荷的高危。
// 两个函数各走各的循环, 就必须有测试把它们钉在一起。
func TestFeasibleAndSelectNeverDisagree(t *testing.T) {
	ctxs := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxRCDATA,
		model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
		model.CtxURLAttr, model.CtxEventHandler,
		model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
		model.CtxScriptBlock, model.CtxScriptComment,
	}
	quotes := []byte{0, '"', 0x27}
	sets := []CharSet{
		allowAll(),
		allowAll().without('"', 0x27, 0x5c),
		allowAll().without('<', '>'),
		seqCS{fakeCS: allowAll(), blocked: map[string]bool{ScriptClose: true}},
		seqCS{fakeCS: allowAll().without('"', 0x27, 0x5c), blocked: map[string]bool{ScriptClose: true}},
		seqCS{fakeCS: allowAll().without('<'), blocked: map[string]bool{ScriptClose: true}},
	}

	for _, c := range ctxs {
		for _, q := range quotes {
			for i, cs := range sets {
				feasible := Feasible(c, q, cs)
				picked := len(Select(c, q, "", cs, 0)) > 0 ||
					len(SelectTier(c, q, "", cs, 0, TierEvasive)) > 0
				if feasible != picked {
					t.Errorf("上下文 %s 引号 %q 字符集 #%d: 判定=%v 但选型给出载荷=%v",
						c, q, i, feasible, picked)
				}
			}
		}
	}
}
