package crawler

import (
	"net/url"
	"strings"
	"testing"
)

// c2OldNormalizePassiveScheme 是 normalizePassive 在只改端口/协议这一处之前的原样拷贝
// (省略会话令牌那一步, 语料里没有令牌), 用来逐条对表。
func c2OldNormalizePassive(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Port() == "80" || u.Port() == "443" {
		u.Host = u.Hostname()
	}
	if u.Scheme == "http" {
		u.Scheme = "https"
	}
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	if strings.ContainsAny(u.Path, " \"<>{}|^") {
		return ""
	}
	return u.String()
}

// 非默认端口的 http 地址不能被改成 https: 那是对着明文端口说 TLS, 必然握手失败。
func TestNormalizePassiveKeepsHTTPOnNonDefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		// 改动点: 非默认端口保持 http
		"http://a.com:8080/x?y=1":      "http://a.com:8080/x?y=1",
		"http://a.com:8000/":           "http://a.com:8000/",
		"http://a.com:8080":            "http://a.com:8080/",
		"http://[::1]:8000/p":          "http://[::1]:8000/p",
		"http://127.0.0.1:3000/a#frag": "http://127.0.0.1:3000/a",
		// 原有行为不变: 默认端口 (或没写端口) 的 http 照旧统一成 https
		"http://a.com:80/x":  "https://a.com/x",
		"http://a.com/x":     "https://a.com/x",
		"http://a.com":       "https://a.com/",
		"http://a.com:443/x": "https://a.com/x",
		"//a.com/x":          "https://a.com/x",
		"//a.com:8080/x":     "https://a.com:8080/x", // 协议相对写法本来就补的是 https
		// https 不受影响: 非默认端口保留, 默认端口去掉
		"https://a.com:8443/x":     "https://a.com:8443/x",
		"https://a.com:443/x":      "https://a.com/x",
		"https://a.com:80/x":       "https://a.com/x",
		"https://a.com/x":          "https://a.com/x",
		"https://a.com:8080/x?q=1": "https://a.com:8080/x?q=1",
	} {
		if got := normalizePassive(in); got != want {
			t.Errorf("normalizePassive(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 对表: 新旧实现在大批 协议 x 主机 x 端口 x 路径 的组合上只有一种差异 ——
// "http 且端口既不是空也不是 80/443", 而且差异恰好是 scheme 保持 http。
func TestNormalizePassiveOnlyDiffersOnNonDefaultHTTPPort(t *testing.T) {
	schemes := []string{"http://", "https://", "//"}
	hosts := []string{"a.com", "www.a.com", "127.0.0.1", "[::1]", "a-b.c_d.com"}
	ports := []string{"", ":80", ":443", ":8080", ":8443", ":8000", ":3000", ":0", ":65535", ":81", ":4430"}
	paths := []string{"", "/", "/a/b?c=d", "/a b", "/%22", "/x#f"}

	diffs := 0
	for _, s := range schemes {
		for _, h := range hosts {
			for _, p := range ports {
				for _, path := range paths {
					in := s + h + p + path
					old, got := c2OldNormalizePassive(in), normalizePassive(in)
					if old == got {
						continue
					}
					diffs++
					nonDefault := s == "http://" && p != "" && p != ":80" && p != ":443"
					if !nonDefault {
						t.Errorf("normalizePassive(%q) = %q, 改动前 %q: 只有\"http + 非默认端口\"才允许不同", in, got, old)
						continue
					}
					if !strings.HasPrefix(old, "https://") || got != "http://"+strings.TrimPrefix(old, "https://") {
						t.Errorf("normalizePassive(%q) = %q, 应当恰好是改动前 %q 的 http 版本", in, got, old)
					}
				}
			}
		}
	}
	if diffs == 0 {
		t.Fatal("没有任何差异: 对表语料没有覆盖到非默认端口的 http 地址")
	}
	t.Logf("对表: 共 %d 条新旧不同, 全部是 http + 非默认端口", diffs)
}

// 归档吸收: 非默认端口的 http 地址作为种子和注入点基准地址时保持 http。
func TestAbsorbPassiveKeepsPlainHTTPPortSeeds(t *testing.T) {
	c := c2NewCrawler(t, "https://example.com/")
	seeds, _ := c.AbsorbPassive([]string{
		"http://example.com:8080/app/search?q=1",
		"http://example.com/home?x=1",
	})
	got := strings.Join(seeds, "\n")
	if !strings.Contains(got, "http://example.com:8080/app/search?q=1") {
		t.Errorf("8080 端口的种子应当保持 http, 实际:\n%s", got)
	}
	if strings.Contains(got, "https://example.com:8080") {
		t.Errorf("不该出现 https://example.com:8080:\n%s", got)
	}
	if !strings.Contains(got, "https://example.com/home?x=1") {
		t.Errorf("默认端口的 http 种子照旧改成 https:\n%s", got)
	}
	for _, p := range c.Points() {
		if strings.Contains(p.Base.URL, ":8080") && !strings.HasPrefix(p.Base.URL, "http://example.com:8080/") {
			t.Errorf("注入点的基准地址协议不对: %s", p.Base.URL)
		}
	}
}

// 真实归档上: 新旧 normalizePassive 的差异全是"http + 非默认端口", 并统计有多少条。
// 语料不随仓库分发, 见 c2EachRealArchive。
func TestNormalizePassivePortOnRealArchives(t *testing.T) {
	total, diffs := 0, 0
	c2EachRealArchive(t, func(name string, urls []string) {
		n := 0
		for _, raw := range urls {
			total++
			old, got := c2OldNormalizePassive(raw), normalizePassive(raw)
			if old == got {
				continue
			}
			n++
			diffs++
			if !strings.HasPrefix(raw, "http://") || got != "http://"+strings.TrimPrefix(old, "https://") {
				t.Errorf("%s: %q 新旧不同 (%q vs %q), 但不是 http + 非默认端口", name, raw, got, old)
			}
		}
		t.Logf("%s: %d 条, 其中 %d 条因非默认端口保持 http", name, len(urls), n)
	})
	t.Logf("合计 %d 条, %d 条变化", total, diffs)
}
