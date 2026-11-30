package passive

import "testing"

// TestIsPublicDomainProtectsInternalAssets 是一条隐私约束。
//
// 内网资产不能被送去查归档。那些服务查不到任何东西, 而"我们正在扫这个域名"
// 这件事本身反倒泄露给了第三方。企业内网域名尤其敏感。
func TestIsPublicDomainProtectsInternalAssets(t *testing.T) {
	internal := []string{
		"127.0.0.1", "10.0.0.5", "192.168.1.1", "::1",
		"localhost", "jenkins", "gitlab",
		"app.local", "api.internal", "srv.intranet", "host.lan",
		"portal.corp", "dev.test",
	}
	for _, h := range internal {
		if IsPublicDomain(h) {
			t.Errorf("%q 是内网或本地目标, 不应送去查归档", h)
		}
	}

	public := []string{"example.com", "www.example.com", "a.b.example.co.uk"}
	for _, h := range public {
		if !IsPublicDomain(h) {
			t.Errorf("%q 是公网域名, 应当允许查归档", h)
		}
	}
}

// TestRegistrableDomain 验证取可注册域。
// 归档服务按域名组织数据, 用完整主机名去查会漏掉同站的其他子域。
func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":          "example.com",
		"www.example.com":      "example.com",
		"a.b.c.example.com":    "example.com",
		"rct-api.sofinco.fr":   "sofinco.fr",
		"shop.example.co.uk":   "example.co.uk",
		"a.b.example.com.cn":   "example.com.cn",
		"www.example.com:8443": "example.com",
	}
	for in, want := range cases {
		if got := RegistrableDomain(in); got != want {
			t.Errorf("RegistrableDomain(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// TestSameSiteRejectsLookalikes 验证相似域名会被拒绝。
//
// 归档和搜索服务的结果里常混入仿冒域名。真实查询 sofinco.fr 时就返回过
// espace-sofinco.com 这类钓鱼站点的地址。把它们当目标扫, 等于打到别人的资产上。
func TestSameSiteRejectsLookalikes(t *testing.T) {
	if sameSite("espace-sofinco.com", "sofinco.fr") {
		t.Error("仿冒域名必须被拒绝")
	}
	if sameSite("notsofinco.fr", "sofinco.fr") {
		t.Error("后缀相似的域名必须被拒绝")
	}
	if !sameSite("api.sofinco.fr", "sofinco.fr") {
		t.Error("真实子域应当被接受")
	}
	if !sameSite("sofinco.fr", "sofinco.fr") {
		t.Error("域名自身应当被接受")
	}
}

func TestCleanHostStripsWildcard(t *testing.T) {
	cases := map[string]string{
		"*.example.com":      "example.com",
		"  API.Example.com ": "api.example.com",
		"a.example.com.":     "a.example.com",
		"other.com":          "",
		"bad host.com":       "",
		"":                   "",
	}
	for in, want := range cases {
		if got := cleanHost(in, "example.com"); got != want {
			t.Errorf("cleanHost(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

func TestDefaultSourcesRegistered(t *testing.T) {
	if len(DefaultURLSources()) < 4 {
		t.Error("地址来源应当至少有 4 个")
	}
	if len(DefaultSubdomainSources()) < 3 {
		t.Error("子域来源应当至少有 3 个")
	}
	seen := map[string]bool{}
	for _, s := range append(DefaultURLSources(), DefaultSubdomainSources()...) {
		if s.Name() == "" {
			t.Error("来源必须有名字")
		}
		if seen[s.Name()] {
			t.Errorf("来源名重复: %s", s.Name())
		}
		seen[s.Name()] = true
	}
}
