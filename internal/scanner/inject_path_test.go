package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// 路径注入不能在原始 URL 上做字符串替换: 段值常常也出现在主机名或查询串里。
func TestInjectPathSegmentTargetsTheRightSegment(t *testing.T) {
	const u = "https://api.example.com/api/api?v=api"
	got := injectPathSegment(u, model.PathSegPrefix+"1", "XX")
	if got != "https://api.example.com/api/XX?v=api" {
		t.Fatalf("替换第 1 段得到 %q", got)
	}
	got = injectPathSegment(u, model.PathSegPrefix+"0", "XX")
	if got != "https://api.example.com/XX/api?v=api" {
		t.Fatalf("替换第 0 段得到 %q", got)
	}
}

// 末尾带斜杠的路径追加时不能拼出双斜杠。
//
// 这条守的是一次真实失败: /p/shop/ 追加后成了 /p/shop//探针, 服务端把多余的
// 斜杠规范化掉并发了一次重定向, 而重定向会把 URL 重新编码一遍,
// %3C 变成 %253C, 服务端解出来是字面量 %3C —— 于是一个真实的路径型反射
// 被判成"已正确转义"漏报掉了。
func TestInjectPathSegmentAppendAvoidsDoubleSlash(t *testing.T) {
	for _, u := range []string{
		"https://x.com/p/shop/",
		"https://x.com/p/shop",
		"https://x.com/",
	} {
		got := injectPathSegment(u, model.PathAppendName, "PROBE")
		if strings.Contains(strings.TrimPrefix(got, "https://"), "//") {
			t.Errorf("%s 追加后出现双斜杠: %s", u, got)
		}
		if !strings.HasSuffix(got, "/PROBE") {
			t.Errorf("%s 追加后是 %s, 期望以 /PROBE 结尾", u, got)
		}
	}
}

// 只编码在路径里有结构含义的字符, 其余必须原样送达,
// 否则测不出它们在路径上下文里到底活不活。
func TestEscapePathValueKeepsTestableChars(t *testing.T) {
	raw := "a<b>c\"d'e`f/g" + string([]byte{0x5c}) + "h(i)j{k}l;m=n:o-p+q&r$s*t u,v?w#x%y"
	got := escapePathValue(raw)

	for _, c := range []string{"<", ">", "\"", "'", "`", "(", ")", "{", "}", ";", "=", ":", "-", "+", "&", "$", "*", ","} {
		if !strings.Contains(got, c) {
			t.Errorf("字符 %q 被编码了, 它在路径里没有结构含义, 应当原样送达: %s", c, got)
		}
	}
	for _, c := range []string{"%2F", "%5C", "%3F", "%23", "%25", "%20"} {
		if !strings.Contains(got, c) {
			t.Errorf("结构字符应当被编码成 %s, 实际: %s", c, got)
		}
	}
}

// 段下标越界时原样返回, 不能拼出一个乱掉的 URL。
func TestInjectPathSegmentOutOfRange(t *testing.T) {
	const u = "https://x.com/a/b"
	for _, name := range []string{"seg9", "seg-1", "segX", "nonsense"} {
		if got := injectPathSegment(u, name, "P"); got != u {
			t.Errorf("越界段名 %q 应当原样返回, 得到 %s", name, got)
		}
	}
}
