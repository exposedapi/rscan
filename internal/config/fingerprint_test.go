package config

import (
	"net/http"
	"strings"
	"testing"
)

// TestUserAgentLooksLikeBrowser 是一条守卫测试。
//
// 默认 User-Agent 一旦带上 scanner、bot、crawler 这类字样, Akamai 之类的 CDN
// 会直接返回 403。实测过: 带 "scanner" 的 UA 拿到 403, 无头 Chrome 自报的
// "HeadlessChrome" 同样 403, 换成普通 Chrome UA 才放行。
// 被拦之后整轮扫描会以"未发现漏洞"收场, 而这个结论是假的。
func TestUserAgentLooksLikeBrowser(t *testing.T) {
	ua := strings.ToLower(DefaultUserAgent)
	for _, bad := range []string{"scan", "bot", "crawler", "spider", "headless", "python", "curl", "go-http"} {
		if strings.Contains(ua, bad) {
			t.Errorf("默认 UA 不能含有 %q 这类会被 CDN 直接拒绝的字样: %s", bad, DefaultUserAgent)
		}
	}
	for _, want := range []string{"mozilla/5.0", "applewebkit", "chrome", "safari"} {
		if !strings.Contains(ua, want) {
			t.Errorf("默认 UA 应当是完整的浏览器标识, 缺少 %q: %s", want, DefaultUserAgent)
		}
	}
}

// TestFingerprintHeadersComplete 验证特征头齐全。
// 只换 User-Agent 是不够的: 实测同一目标只换 UA 仍然 403,
// 补齐 Sec-Fetch-* 与 Sec-Ch-Ua-* 之后才放行。CDN 校验的是整套头的自洽性。
func TestFingerprintHeadersComplete(t *testing.T) {
	h := http.Header{}
	ApplyFingerprint(h)

	required := []string{
		"Accept", "Accept-Language", "Upgrade-Insecure-Requests",
		"Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-User",
		"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform",
	}
	for _, k := range required {
		if h.Get(k) == "" {
			t.Errorf("缺少浏览器特征头 %s", k)
		}
	}
}

// TestFingerprintDoesNotOverride 验证已有的头不会被覆盖。
// 请求头本身也是注入点之一, 覆盖会把针对请求头的测试抹掉。
func TestFingerprintDoesNotOverride(t *testing.T) {
	h := http.Header{}
	h.Set("Accept-Language", "自定义值")
	h.Set("Sec-Fetch-Site", "same-origin")
	ApplyFingerprint(h)

	if h.Get("Accept-Language") != "自定义值" {
		t.Errorf("已设置的头不应被覆盖, 实际 %q", h.Get("Accept-Language"))
	}
	if h.Get("Sec-Fetch-Site") != "same-origin" {
		t.Errorf("已设置的头不应被覆盖, 实际 %q", h.Get("Sec-Fetch-Site"))
	}
	if h.Get("Sec-Fetch-Dest") == "" {
		t.Error("未设置的头仍应补齐")
	}
}

// TestApplyAuthKeepsInjectedHeaders 验证请求头注入不会被认证配置抹掉。
func TestApplyAuthKeepsInjectedHeaders(t *testing.T) {
	cfg := Default()
	cfg.UserAgent = "配置里的 UA"
	cfg.Cookies = "a=1"

	h := http.Header{}
	h.Set("User-Agent", "注入的 payload")
	cfg.ApplyAuth(h)

	if h.Get("User-Agent") != "注入的 payload" {
		t.Errorf("针对 User-Agent 的注入被配置覆盖了, 实际 %q", h.Get("User-Agent"))
	}
	if h.Get("Cookie") != "a=1" {
		t.Errorf("未设置的 Cookie 仍应填入, 实际 %q", h.Get("Cookie"))
	}
}

// TestSeedURLsStillScoped 验证外部喂入的 URL 同样受作用域约束。
// 一个 URL 列表如果能绕过作用域, 扫描就会打到授权范围之外的资产上。
func TestSeedURLsStillScoped(t *testing.T) {
	cfg := Default()
	cfg.Targets = []string{"https://inside.com/"}
	cfg.SeedURLs = []string{"https://outside.com/a", "https://inside.com/b"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	if cfg.InScope("https://outside.com/a") {
		t.Error("喂入的 URL 不应扩大作用域")
	}
	if !cfg.InScope("https://inside.com/b") {
		t.Error("作用域内的喂入 URL 应被接受")
	}
}
