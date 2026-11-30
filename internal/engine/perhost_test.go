package engine

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

func wildcardCfg(t *testing.T, seeds ...string) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Targets = []string{"https://example.com/"}
	cfg.AllowHosts = []string{"*.example.com"}
	cfg.SeedURLs = seeds
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	return cfg
}

func has(hosts []string, want string) bool {
	for _, h := range hosts {
		if h == want {
			return true
		}
	}
	return false
}

// 通配符扫描发现的主机必须被逐个查归档。
//
// 这条是拿一次静默失效换来的。第一版只看 passive.Collect 返回的 subdomains,
// 而那个列表要开 --passive-subdomains 才有值; 通配符扫描走的是另一条路 ——
// discoverHosts 把子域查齐、探活、归并之后写进 cfg.SeedURLs。
//
// 结果是逐主机查询在通配符扫描上一次都没跑起来, 日志里连一行都没有,
// 而那恰恰是它唯一真正有用的场景: 单主机扫描的域级查询本来就只查那一个主机;
// 几十个主机挤在一次域级抽样里, 小主机才会被巨站吃光额度。
func TestWildcardDiscoveredHostsAreQueried(t *testing.T) {
	cfg := wildcardCfg(t,
		"https://sh.game.example.com/",
		"https://gf.game.example.com/",
		"https://isale.land.example.com/",
	)
	got := inScopeHosts(cfg, nil, "example.com")

	for _, want := range []string{"sh.game.example.com", "gf.game.example.com", "isale.land.example.com"} {
		if !has(got, want) {
			t.Errorf("通配符发现的主机 %s 没有进入逐主机查询列表: %v", want, got)
		}
	}
	if !has(got, "example.com") {
		t.Errorf("目标主机自己也该查: %v", got)
	}
}

// 两个来源都要认: 通配符发现的, 和 --passive-subdomains 查出来的。
func TestBothHostSourcesAreMerged(t *testing.T) {
	cfg := wildcardCfg(t, "https://a.example.com/")
	got := inScopeHosts(cfg, []string{"b.example.com"}, "example.com")

	if !has(got, "a.example.com") || !has(got, "b.example.com") {
		t.Errorf("两个来源应当合并, 实际 %v", got)
	}
}

// 重复的主机只算一次。
func TestDuplicateHostsAreDeduped(t *testing.T) {
	cfg := wildcardCfg(t,
		"https://a.example.com/", "https://a.example.com/x", "http://a.example.com/")
	got := inScopeHosts(cfg, []string{"a.example.com"}, "example.com")

	n := 0
	for _, h := range got {
		if h == "a.example.com" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("同一个主机出现了 %d 次: %v", n, got)
	}
}

// 作用域之外的主机一个都不能查。
//
// 这条边界不能松: 证书透明度或归档里查出来的域名, 不等于有权扫描它。
func TestOutOfScopeHostsAreRejected(t *testing.T) {
	cfg := wildcardCfg(t, "https://ok.example.com/", "https://evil.com/", "https://example.com.evil.com/")
	got := inScopeHosts(cfg, []string{"also-evil.net"}, "example.com")

	for _, bad := range []string{"evil.com", "example.com.evil.com", "also-evil.net"} {
		if has(got, bad) {
			t.Errorf("作用域外的主机 %s 被放进来了: %v", bad, got)
		}
	}
	if !has(got, "ok.example.com") {
		t.Errorf("作用域内的主机反而丢了: %v", got)
	}
}

// 内网主机不送去查第三方归档 —— 那些服务查不到任何东西,
// 而"我们正在扫这个域名"这件事本身反倒泄露给了第三方。
func TestInternalHostsAreNotQueried(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://app.internal/"}
	cfg.AllowHosts = []string{"*.internal", "localhost"}
	cfg.SeedURLs = []string{"https://api.internal/", "http://localhost:8080/"}
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	for _, h := range inScopeHosts(cfg, nil, "app.internal") {
		if strings.HasSuffix(h, ".internal") || h == "localhost" {
			t.Errorf("内网主机 %s 不该被送去查归档", h)
		}
	}
}

// 结果顺序要稳定: 目标主机在前, 其余按名字排序。
// 不排的话同一个目标两次扫描单独查的会是不同的主机子集 (有上限截断)。
func TestHostOrderIsStable(t *testing.T) {
	cfg := wildcardCfg(t, "https://z.example.com/", "https://a.example.com/", "https://m.example.com/")
	first := inScopeHosts(cfg, nil, "example.com")
	for i := 0; i < 3; i++ {
		got := inScopeHosts(cfg, nil, "example.com")
		if strings.Join(got, ",") != strings.Join(first, ",") {
			t.Fatalf("两次结果不同:\n  %v\n  %v", first, got)
		}
	}
	if first[0] != "example.com" {
		t.Errorf("目标主机应排第一, 实际 %v", first)
	}
	rest := first[1:]
	for i := 1; i < len(rest); i++ {
		if rest[i-1] > rest[i] {
			t.Errorf("其余主机应按名字排序, 实际 %v", rest)
			break
		}
	}
}

func TestHostOfSeed(t *testing.T) {
	cases := map[string]string{
		"https://a.example.com/":      "a.example.com",
		"http://b.example.com:8080/x": "b.example.com",
		"  https://c.example.com/  ":  "c.example.com",
		"not a url":                   "",
		"":                            "",
	}
	for in, want := range cases {
		if got := hostOfSeed(in); got != want {
			t.Errorf("hostOfSeed(%q) = %q, 期望 %q", in, got, want)
		}
	}
}
