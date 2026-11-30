package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/engine"
)

// 查历史地址的范围必须贴着作用域。
//
// 这条线守的是一次真实失败: 扫 dg.example.net 时按注册域 example.net 去查,
// 归档返回的 60000 条里属于目标主机的是 0 条 —— 配额被 bbs.example.net 占满,
// 拿回来的又全部被作用域挡掉, 等于白查一遍还慢了一分多钟。
func TestPassiveURLScopeFollowsScope(t *testing.T) {
	cases := []struct {
		name  string
		host  string
		allow []string
		want  string
	}{
		{"默认只扫目标主机, 就只查目标主机", "dg.example.net", nil, "dg.example.net"},
		{"通配符盖住了目标, 查主域", "dg.example.net", []string{"*.example.net"}, "example.net"},
		{"通配符盖不住目标, 不放宽", "dg.example.net", []string{"*.example.com"}, "dg.example.net"},
		{"取最宽的那条", "a.b.example.net", []string{"*.b.example.net", "*.example.net"}, "example.net"},
		{"非通配符条目不放宽范围", "dg.example.net", []string{"other.example.net"}, "dg.example.net"},
		{"通配符正好等于目标主机", "example.net", []string{"*.example.net"}, "example.net"},
		{"目标本就是主域", "example.net", nil, "example.net"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := &config.Config{AllowHosts: c.allow}
			if got := engine.PassiveURLScope(cfg, c.host); got != c.want {
				t.Fatalf("主机 %q 作用域 %v: 得到 %q, 期望 %q", c.host, c.allow, got, c.want)
			}
		})
	}
}

// 通配符目标要把归档查询放宽到主域。
//
// 通配符下整个主域都在作用域内, 这时按主域查归档才拿得全; 反过来, 不加通配符
// 就只能查目标主机。这条依赖 buildConfig 把通配符主域留在 AllowHosts 里。
func TestWildcardTargetWidensArchiveQuery(t *testing.T) {
	cfg, err := buildConfig([]string{"*.example.net"}, &flags{})
	if err != nil {
		t.Fatalf("构造配置失败: %v", err)
	}
	if got := engine.PassiveURLScope(cfg, "dg.example.net"); got != "example.net" {
		t.Fatalf("通配符目标下查归档的范围是 %q, 期望 example.net", got)
	}

	plain, err := buildConfig([]string{"https://dg.example.net/"}, &flags{})
	if err != nil {
		t.Fatalf("构造配置失败: %v", err)
	}
	if got := engine.PassiveURLScope(plain, "dg.example.net"); got != "dg.example.net" {
		t.Fatalf("普通目标下查归档的范围是 %q, 期望 dg.example.net", got)
	}
}

// 只给 --url-file 时, 目标要能从清单自己推出来。
//
// 目标同时决定作用域, 推不出来的话, 自己喂进去的地址反而会被作用域挡在门外。
func TestURLFileDerivesTargets(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "urls.txt")
	body := "https://a.example.com/x?p=1\nhttps://a.example.com/y\nhttps://b.example.com/z\n"
	if err := os.WriteFile(list, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := buildConfig(nil, &flags{urlFile: list})
	if err != nil {
		t.Fatalf("只给清单时构造配置失败: %v", err)
	}
	if len(cfg.Targets) != 2 {
		t.Fatalf("推出来的目标是 %v, 期望两个主机各一个", cfg.Targets)
	}
	for _, u := range []string{"https://a.example.com/x?p=1", "https://b.example.com/z"} {
		if !cfg.InScope(u) {
			t.Errorf("清单里的地址 %s 反而不在作用域内", u)
		}
	}
	if cfg.InScope("https://c.example.com/z") {
		t.Error("清单里没有的主机不该在作用域内")
	}
}
