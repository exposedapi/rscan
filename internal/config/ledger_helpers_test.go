package config

import "testing"

// DangerousKeyword 只给账目用来说明"为什么跳过": 它必须和 IsDangerous 永远同进退 ——
// 任何一条地址, IsDangerous 为真当且仅当 DangerousKeyword 非空。放行与否仍只看 IsDangerous。
func TestDangerousKeywordAgreesWithIsDangerous(t *testing.T) {
	cfg := Default()
	var urls []string
	for _, kw := range defaultDangerous {
		urls = append(urls,
			"http://t.example/"+kw,
			"http://t.example/a/"+kw+"/1",
			"http://t.example/x?do="+kw,
			"http://t.example/x?next=/"+kw+"#f",
			"http://t.example/X/"+kw+"Z",
			"http://"+kw+".t.example/", // 主机名里的关键字不算 (见 IsDangerous)
			"http://t.example:8080/"+kw,
		)
	}
	urls = append(urls, "http://t.example/", "http://t.example/a/b?c=d", "javascript:void(0)", "/relative/logout", "/relative/ok", "")
	for _, u := range urls {
		if got, want := cfg.DangerousKeyword(u) != "", cfg.IsDangerous(u); got != want {
			t.Errorf("%q: DangerousKeyword 非空 = %v, IsDangerous = %v", u, got, want)
		}
	}
	for u, want := range map[string]string{
		"http://t.example/logout":      "logout",
		"http://t.example/exit-poll":   "exit",
		"http://t.example/a?x=DELETE":  "delete",
		"http://t.example/ok":          "",
		"http://exit.example.org/safe": "",
	} {
		if got := cfg.DangerousKeyword(u); got != want {
			t.Errorf("DangerousKeyword(%q) = %q, 期望 %q", u, got, want)
		}
	}
}

// HostInScope 只看主机: 与 InScope 的关系是 InScope = HostInScope && 没被排除规则挡下 (且是 http/https)。
func TestHostInScopeMatchesInScopeWithoutRegexes(t *testing.T) {
	cfg := Default()
	cfg.Targets = []string{"https://www.example.com/"}
	cfg.AllowHosts = []string{"*.cdn.example.net", "api.partner.org"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"www.example.com", "WWW.EXAMPLE.COM", "sub.www.example.com", "example.com", "x.cdn.example.net",
		"cdn.example.net", "api.partner.org", "evil.partner.org", "other.org", "127.0.0.1", "www.example.com.evil.org",
	} {
		in := cfg.InScope("https://" + host + "/p")
		if got := cfg.HostInScope(host); got != in {
			t.Errorf("%s: HostInScope = %v, InScope = %v (没有排除规则时应当一致)", host, got, in)
		}
	}
	// 排除规则挡下的链接: 主机在范围内、InScope 为假 —— 账目靠这个分清"站外"和"被排除"。
	cfg2 := Default()
	cfg2.Targets = []string{"https://www.example.com/"}
	cfg2.ExcludeRe = []string{`/private`}
	if err := cfg2.Compile(); err != nil {
		t.Fatal(err)
	}
	if cfg2.InScope("https://www.example.com/private/x") || !cfg2.HostInScope("www.example.com") {
		t.Error("被排除规则挡下的链接: InScope 应为假、HostInScope 应为真")
	}
}
