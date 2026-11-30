package config

import "testing"

// 用户的 --exclude / --include 正则照"人读得懂的写法"写 (删除、name='x'), 而爬虫交过来的地址里
// 非 ASCII 字节、引号、空格已经被 normalizeURL 编码成 %XX 了。InScope 要两种写法都试:
// 排除是任一命中就排除, 包含是任一命中就算命中 —— 只会比只看原样多排除 / 多包含, 不会放过原来排除掉的地址。

func compiled(t *testing.T, tune func(*Config)) *Config {
	t.Helper()
	c := Default()
	c.Targets = []string{"https://ex.com/"}
	tune(c)
	if err := c.Compile(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInScopeExcludeMatchesReadableAndEncodedForm(t *testing.T) {
	c := compiled(t, func(c *Config) { c.ExcludeRe = []string{`删除`, `name='x'`, `op=drop table`} })
	cases := []struct {
		url  string
		want bool
	}{
		// 编码后的写法 (爬虫实际交来的): 按可读写法写的正则要能排除
		{"https://ex.com/admin?op=%E5%88%A0%E9%99%A4&id=3", false},
		{"https://ex.com/q?name=%27x%27", false},
		{"https://ex.com/q?op=drop%20table", false},
		{"https://ex.com/q?op=%64rop%20table", false}, // 字母也被编码的写法
		// 原样写法: 和改动前一样照排
		{"https://ex.com/admin?op=删除&id=3", false},
		{"https://ex.com/q?name='x'", false},
		// 混着裸百分号的地址 (url.PathUnescape 会整个报错): 其余合法转义照样解
		{"https://ex.com/admin?q=100%&op=%E5%88%A0%E9%99%A4", false},
		{"https://ex.com/admin?q=%zz&op=%E5%88%A0%E9%99%A4", false},
		{"https://ex.com/admin?op=%E5%88%A", true}, // 不完整的转义不解, 也就匹配不上
		// 对照: 无关地址不受影响
		{"https://ex.com/admin?op=ok&id=4", true},
		{"https://ex.com/q?name=%27y%27", true},
		{"https://ex.com/a%20b?x=1", true},
		{"https://ex.com/", true},
	}
	for _, tc := range cases {
		if got := c.InScope(tc.url); got != tc.want {
			t.Errorf("InScope(%q) = %v, 期望 %v", tc.url, got, tc.want)
		}
	}
}

// 用编码写法写的正则 (%E5%88%A0) 照旧有效: 原样匹配仍然试。
func TestInScopeExcludeWrittenInEncodedFormStillWorks(t *testing.T) {
	c := compiled(t, func(c *Config) { c.ExcludeRe = []string{`%E5%88%A0%E9%99%A4`} })
	if c.InScope("https://ex.com/admin?op=%E5%88%A0%E9%99%A4") {
		t.Error("按编码写法写的排除正则应当照旧生效")
	}
	if !c.InScope("https://ex.com/admin?op=ok") {
		t.Error("对照: 无关地址应当在范围内")
	}
}

func TestInScopeIncludeMatchesReadableAndEncodedForm(t *testing.T) {
	c := compiled(t, func(c *Config) { c.IncludeRe = []string{`搜索`, `^https://ex\.com/news/`} })
	cases := []struct {
		url  string
		want bool
	}{
		{"https://ex.com/s?kw=%E6%90%9C%E7%B4%A2", true}, // 编码形式靠解码后命中
		{"https://ex.com/s?kw=搜索", true},                 // 原样命中
		{"https://ex.com/news/1", true},
		{"https://ex.com/other?kw=%E5%85%B6%E4%BB%96", false},
		{"https://ex.com/other", false},
	}
	for _, tc := range cases {
		if got := c.InScope(tc.url); got != tc.want {
			t.Errorf("InScope(%q) = %v, 期望 %v", tc.url, got, tc.want)
		}
	}
}

// 对照: 没配正则时不做任何多余的事 (范围判定与改动前完全一样), 主机白名单照旧是第一道闸。
func TestInScopeWithoutRegexesUnchanged(t *testing.T) {
	c := compiled(t, func(c *Config) {})
	for _, u := range []string{"https://ex.com/a?x=%E4%B8%AD", "https://ex.com/a?x=%zz", "https://sub.ex.com/"} {
		if !c.InScope(u) {
			t.Errorf("InScope(%q) 应当为真", u)
		}
	}
	if c.InScope("https://evil.com/a?x=%E4%B8%AD") {
		t.Error("不在白名单里的主机必须在范围外")
	}
	// 排除正则不能把"主机不在范围"翻成"在范围"
	c2 := compiled(t, func(c *Config) { c.ExcludeRe = []string{`zzz`} })
	if c2.InScope("https://evil.com/%7A%7A%7A") {
		t.Error("主机不在白名单里, 无论正则怎么匹配都不在范围内")
	}
}

func TestPercentDecodeLenient(t *testing.T) {
	cases := map[string]string{
		"":                              "",
		"abc":                           "abc",
		"%41%62c":                       "Abc",
		"%e4%b8%ad":                     "中",
		"100%":                          "100%",
		"%zz%41":                        "%zzA",
		"%4":                            "%4",
		"a%2":                           "a%2",
		"%%41":                          "%A",
		"x%25y":                         "x%y",
		"%E5%88%A0%E9%99%A4&id=%27x%27": "删除&id='x'",
	}
	for in, want := range cases {
		if got := percentDecodeLenient(in); got != want {
			t.Errorf("percentDecodeLenient(%q) = %q, 期望 %q", in, got, want)
		}
	}
}
