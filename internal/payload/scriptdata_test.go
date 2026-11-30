package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestScriptDataNeedsAngleBracket 是这次修复要守住的关键一条。
//
// 数据块里的内容不执行, 唯一的出路是用 </script> 把它闭合掉, 所以没有左尖括号
// 就一条路都没有。被误判成 script_comment 的时候不是这样: 那条路只要 * 和 /,
// 而这两个字符几乎在哪都活着 —— offer.cyberghostvpn.com 的 29 处误报正是这么来的,
// 那里 < 明明被转成了 &lt;。
func TestScriptDataNeedsAngleBracket(t *testing.T) {
	cs := allowAll()
	cs.allowed['<'] = false

	if Feasible(model.CtxScriptData, 0, cs) {
		t.Error("左尖括号被过滤时, 数据块不应判为可打通")
	}
	if got := Select(model.CtxScriptData, 0, "script", cs, 8); len(got) != 0 {
		t.Errorf("期望选不出载荷, 实际选出 %d 条: %+v", len(got), got)
	}

	// 作为对照: 同样的字符集在 script_comment 下是能打通的 ——
	// 这正是修复前那批高危的由来。
	if !Feasible(model.CtxScriptComment, 0, cs) {
		t.Error("对照组失效: script_comment 在同样字符集下本应可打通")
	}
}

// TestScriptDataPayloadClosesScriptTag 验证字符齐全时给出的是闭合 script 的载荷。
//
// 标签名要如实填成 script: 填错就会拼成 </textarea>, 打不开这个块。
func TestScriptDataPayloadClosesScriptTag(t *testing.T) {
	got := Select(model.CtxScriptData, 0, "script", allowAll(), 8)
	if len(got) == 0 {
		t.Fatal("字符齐全时应当能选出载荷")
	}
	for _, c := range got {
		if !strings.Contains(c.Value, "</script>") {
			t.Errorf("数据块载荷必须先闭合 script, 实际 %q", c.Value)
		}
	}
}
