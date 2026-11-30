package block

import (
	"strings"
	"testing"
)

// 取标题不能因为响应体不是合法 UTF-8 就崩掉。
//
// 这条守的是一次真实崩溃: 主机探测阶段抓到一个非 UTF-8 的响应体,
// ExtractTitle 先用 strings.ToLower 做了个小写副本再在上面找下标,
// 而 ToLower 会把每个非法字节替换成 U+FFFD, 三字节一个 ——
// 875 字节的原串转换后涨到一千多字节, 算出的下标越过原串末尾,
// body[i:] 直接 panic, 整轮扫描当场中断。
//
// 反方向同样有问题: 土耳其语的 İ 转小写会变短, 那时不会崩,
// 但会静默取出错位的标题, 比崩了更难发现。
func TestExtractTitleSurvivesNonUTF8(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "非 UTF-8 字节在标题之前",
			body: strings.Repeat("\xff\xfe", 400) + "<TITLE>Blocked</TITLE>",
			want: "Blocked",
		},
		{
			name: "非 UTF-8 字节在标题之后",
			body: "<title>Access Denied</title>" + strings.Repeat("\x80\x81", 400),
			want: "Access Denied",
		},
		{
			name: "整个响应体都是二进制",
			body: strings.Repeat("\xff\xfe\x00\x01", 300),
			want: "",
		},
		{
			name: "转小写会变短的字符在标题之前",
			body: strings.Repeat("İ", 400) + "<TITLE>Forbidden</TITLE>",
			want: "Forbidden",
		},
		{
			name: "大小写混写的标签",
			body: "<HtMl><TiTlE>  Just a moment  </TiTlE>",
			want: "Just a moment",
		},
		{
			name: "标题保留原始大小写",
			body: "<title>ACCESS Denied</title>",
			want: "ACCESS Denied",
		},
		{
			name: "带属性的 title 标签",
			body: `<title lang="en">Attention Required</title>`,
			want: "Attention Required",
		},
		{
			name: "只有开标签没有闭标签",
			body: "<title>没有结尾",
			want: "",
		},
		{
			name: "没有 title",
			body: "<html><body>hello</body></html>",
			want: "",
		},
		{
			name: "空响应体",
			body: "",
			want: "",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// 崩溃会让整个测试进程挂掉, 所以这里不需要额外的 recover ——
			// panic 本身就是失败。
			got := ExtractTitle(c.body)
			if got != c.want {
				t.Errorf("取到 %q, 期望 %q", got, c.want)
			}
		})
	}
}

// 拦截判定这一层也要能吃下二进制响应体。
//
// 主机探测阶段什么都可能抓到 —— 图片、未解压的内容、协议不匹配的响应。
// 这些不该让扫描器崩掉, 更不该被误判成拦截页。
func TestLooksHTTPSurvivesBinaryBody(t *testing.T) {
	bodies := []string{
		strings.Repeat("\xff\xfe", 400),
		strings.Repeat("\x00", 800),
		"\x89PNG\r\n\x1a\n" + strings.Repeat("\xde\xad\xbe\xef", 200),
	}
	for _, status := range []int{200, 403, 429, 503} {
		for _, b := range bodies {
			if LooksHTTP(status, b) && status == 200 {
				t.Errorf("状态 %d 的二进制响应不该被判成拦截页", status)
			}
		}
	}
}

// asciiLower 绝不能改变字节长度 —— 整个修复就建立在这一点上。
func TestASCIILowerPreservesLength(t *testing.T) {
	inputs := []string{
		"ABCdef123",
		strings.Repeat("\xff\xfe", 100),
		"İİİ",                          // 土耳其大写 I 带点: ToLower 会让它变短
		"K",                            // 开尔文符号: ToLower 会让它变短
		"<TITLE>x</TITLE>\xff\xfe\x00", // 混合
	}
	for _, in := range inputs {
		if got := asciiLower(in); len(got) != len(in) {
			t.Errorf("输入 %d 字节, 输出 %d 字节 —— 长度必须保持不变", len(in), len(got))
		}
	}
	if got := asciiLower("ABC"); got != "abc" {
		t.Errorf("ASCII 大写应当转成小写, 得到 %q", got)
	}
	// 非 ASCII 字节要原样保留, 不能动
	const raw = "\xff\xfe\xc3\x89"
	if got := asciiLower(raw); got != raw {
		t.Errorf("非 ASCII 字节应当原样保留, 得到 %q", got)
	}
}
