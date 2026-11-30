package detect

import (
	"html"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestProbeRawEcho: 服务端原样回显, 所有特殊字符都应判定为存活。
func TestProbeRawEcho(t *testing.T) {
	p := NewProbe()
	body := "<html><body><div>" + p.Value + "</div></body></html>"

	res := p.Inspect(body)
	if len(res) != 1 {
		t.Fatalf("期望 1 处落点, 实际 %d", len(res))
	}
	s := res[0]
	if !s.Complete {
		t.Fatalf("探针切片不完整, 已解析: %q", s.KeptString())
	}
	if s.Context != model.CtxHTMLText {
		t.Errorf("上下文应为 HTML 文本, 实际 %s", s.Context)
	}
	for _, c := range specials {
		if !s.Kept[c] {
			t.Errorf("字符 %q 应存活, 实际回显为 %q", string(c), s.Raw[c])
		}
	}
	if !s.Allows('<', '>', '/') {
		t.Error("Allows 应对原样回显返回 true")
	}
}

// TestProbeHTMLEscaped: 服务端做了标准 HTML 实体编码。
// 这是最常见的正确防护, 扫描器必须认出来并且不报漏洞。
func TestProbeHTMLEscaped(t *testing.T) {
	p := NewProbe()
	body := "<div>" + html.EscapeString(p.Value) + "</div>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("探针解析失败: %+v", res)
	}
	s := res[0]

	// html.EscapeString 会处理 < > & ' "
	for _, c := range []byte{'<', '>', '&', '\'', '"'} {
		if s.Kept[c] {
			t.Errorf("字符 %q 已被实体编码, 不应判为存活", string(c))
		}
		if s.Raw[c] == string(c) || s.Raw[c] == "" {
			t.Errorf("字符 %q 的回显记录异常: %q", string(c), s.Raw[c])
		}
	}
	// 其余字符未被编码, 应当存活
	for _, c := range []byte{'/', 0x5c, '(', ')', '{', '}', ';', '=', ':', '-', '+', '`'} {
		if !s.Kept[c] {
			t.Errorf("字符 %q 未被编码, 应判为存活, 实际 %q", string(c), s.Raw[c])
		}
	}
	if s.Allows('<') {
		t.Error("尖括号已被编码, Allows 必须返回 false")
	}
	if got := s.FilteredString(); !strings.Contains(got, "&lt;") {
		t.Errorf("过滤说明应包含实体编码结果, 实际 %q", got)
	}
}

// TestProbePartialFilter: 黑名单只删尖括号, 引号仍然放行。
// 这类半吊子防护在属性上下文里依然可以被打穿, 探针必须精确区分。
func TestProbePartialFilter(t *testing.T) {
	p := NewProbe()
	filtered := strings.NewReplacer("<", "", ">", "").Replace(p.Value)
	body := "<a title=\"" + filtered + "\">x</a>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("探针解析失败: %+v", res)
	}
	s := res[0]
	if s.Context != model.CtxAttrDouble {
		t.Errorf("上下文应为双引号属性, 实际 %s", s.Context)
	}
	if s.Kept['<'] || s.Kept['>'] {
		t.Error("尖括号被删除, 不应判为存活")
	}
	if s.Raw['<'] != "" {
		t.Errorf("被删除的字符回显应为空, 实际 %q", s.Raw['<'])
	}
	// 属性上下文里, 双引号存活就意味着可以逃逸出属性
	if !s.Kept['"'] {
		t.Error("双引号未被过滤, 应判为存活")
	}
	if !s.Allows('"', '=', '(') {
		t.Error("引号等号括号都在, Allows 应返回 true")
	}
}

// TestProbeNoReflection: 参数根本没有回显。
func TestProbeNoReflection(t *testing.T) {
	p := NewProbe()
	if res := p.Inspect("<html><body>nothing here</body></html>"); res != nil {
		t.Errorf("无反射时应返回 nil, 实际 %+v", res)
	}
}

// TestProbeInScriptString: 落在 JS 字符串里, 上下文与字符存活都要正确。
func TestProbeInScriptString(t *testing.T) {
	p := NewProbe()
	body := "<script>var name='" + p.Value + "';</script>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("探针解析失败: %+v", res)
	}
	if res[0].Context != model.CtxScriptString {
		t.Errorf("上下文应为 JS 字符串, 实际 %s", res[0].Context)
	}
	if !res[0].Kept['\''] {
		t.Error("单引号原样回显, 应判为存活")
	}
}

// TestProbeMultipleReflections: 同一个参数在页面上回显多次, 各自上下文不同。
func TestProbeMultipleReflections(t *testing.T) {
	p := NewProbe()
	body := "<div>" + p.Value + "</div><input value=\"" + html.EscapeString(p.Value) + "\">"

	res := p.Inspect(body)
	if len(res) != 2 {
		t.Fatalf("期望 2 处落点, 实际 %d", len(res))
	}
	if res[0].Context != model.CtxHTMLText {
		t.Errorf("第一处应为 HTML 文本, 实际 %s", res[0].Context)
	}
	if res[1].Context != model.CtxAttrDouble {
		t.Errorf("第二处应为双引号属性, 实际 %s", res[1].Context)
	}
	if !res[0].Kept['<'] {
		t.Error("第一处未编码, 尖括号应存活")
	}
	if res[1].Kept['<'] {
		t.Error("第二处已编码, 尖括号不应存活")
	}
}

// TestRandTokenUnique: 令牌必须互不相同, 否则存储型的关联会串。
func TestRandTokenUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		tok := RandToken(8)
		if len(tok) != 8 {
			t.Fatalf("长度应为 8, 实际 %d", len(tok))
		}
		if seen[tok] {
			t.Fatalf("出现重复令牌: %s", tok)
		}
		seen[tok] = true
	}
}
