package config

import (
	"strings"
	"testing"
)

// oldIsDangerous 是改动前 IsDangerous 的原样拷贝 (对整条 URL 做子串匹配),
// 用来和新实现逐条对表。
func oldIsDangerous(rawURL string) bool {
	low := strings.ToLower(rawURL)
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasKeyword(s string) bool {
	low := strings.ToLower(s)
	for _, kw := range defaultDangerous {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func newDangerCfg(t *testing.T, target string) *Config {
	t.Helper()
	cfg := Default()
	cfg.Targets = []string{target}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// 主机名带关键字的站点 (dropzone.example.com 里有 drop) 不该整站被当成破坏性链接。
func TestIsDangerousIgnoresHostName(t *testing.T) {
	cfg := newDangerCfg(t, "https://www.dropzone.example.com/")
	for _, u := range []string{
		"https://www.dropzone.example.com/",
		"https://www.dropzone.example.com",
		"https://www.dropzone.example.com/home",
		"https://www.dropzone.example.com/search?q=1",
		"https://www.dropzone.example.com:8443/home",
		"http://exit.example.org/",
		"https://remove.bg/upload",
		"https://www.purgecss.com/docs/getting-started#install",
		"https://delete.me/faq",
		"https://destroy-all.example.com/a",
		"https://logout.example.com/",
		"https://drop.例え.jp/a",
		"https://[::1]:8080/a",
		"HTTPS://DropBox.COM/Home",
	} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s: 只有主机名带关键字, 不该判为破坏性", u)
		}
	}
}

// 路径和查询串上的判定一个都不能松。
func TestIsDangerousStillCatchesPathAndQuery(t *testing.T) {
	cfg := newDangerCfg(t, "https://www.dropzone.example.com/")
	for _, u := range []string{
		// 路径
		"https://a.com/logout",
		"https://a.com/account/delete?id=1",
		"https://a.com/admin/delete/1",
		"https://a.com/user/reset-password",
		"https://a.com/items/remove/5",
		"https://a.com/x/LOGOUT",
		"https://a.com/x/Sign-Out",
		"https://a.com/api/v1/users/12/deactivate",
		"https://a.com/newsletter/unsubscribe",
		"https://a.com/cache/purge",
		"https://a.com/session/destroy",
		"https://a.com/dropdown/menu",     // 子串匹配就是这么严, 保持不变
		"https://a.com/exiting",           // 同上
		"https://a.com/products/backdrop", // 同上
		// 查询串
		"https://a.com/?action=delete",
		"https://a.com/x?redirect=/logout",
		"https://a.com/x?a=1&op=remove&b=2",
		"https://a.com/search?q=how+to+remove+stains",
		"https://a.com/?utm_campaign=summer_drop",
		"https://a.com/x?next=https://b.com/logout",
		// 片段 (单页应用的哈希路由)
		"https://a.com/#/logout",
		"https://a.com/app#!/delete/3",
		// 主机名和路径都带
		"https://www.dropzone.example.com/delete",
		"https://www.dropzone.example.com/x?action=drop",
		"https://exit.example.org/logout",
		// 没有查询串时主机后紧跟关键字
		"https://a.com?x=logout",
		"https://a.com#logout",
		"http://a.com\\logout", // 反斜杠: 浏览器当成 /logout
		// 端口后面的路径
		"https://a.com:8443/logout",
		"http://127.0.0.1:8080/account/delete",
		"https://[::1]:8080/logout",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s: 路径/查询串/片段里有关键字, 必须判为破坏性", u)
		}
	}
}

// 认不清结构的形态一律整串检查, 和改动前一样严。
func TestIsDangerousFallsBackToWholeStringWhenUnsure(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")
	for _, u := range []string{
		"logout",                                    // 没有 scheme://
		"/logout",                                   // 相对路径
		"dropzone.example.com/home",                 // 没有 scheme, 无从判断哪段是主机: 整串检查
		"//dropzone.example.com/home",               // 协议相对写法, 同上
		"/go?u=http://x.com/ok&drop=1",              // "://" 出现在查询串里, 不是 scheme 分隔
		"/go?u=http://x.com/logout",                 // 同上
		"https://user:pw@dropzone.example.com/home", // 带用户信息: 不去猜, 整串检查
		"https://a.com;logout/",                     // 主机部分有分号
		"https://a.com:80logout/",                   // 非数字端口
		"https://a b.com/x drop",                    // 空白
		"https://[::1/logout",                       // 方括号没闭合
		"1http://dropzone.example.com/x",            // 不是合法 scheme
		"https://%64rop.example.com/",               // 百分号编码的主机: 不去猜
		"https://a.com/x?u=://logout",               // "://" 前面就是路径
		"data://a.com/x;logout,",                    // 其他 scheme 同样只剥主机, 路径里的关键字照旧命中
		"http://a.com:8080:9090/x;delete=1",         // 多个冒号
	} {
		want := oldIsDangerous(u)
		if got := cfg.IsDangerous(u); got != want {
			t.Errorf("IsDangerous(%q) = %v, 期望和改动前一致 %v", u, got, want)
		}
	}
}

// isPlainHostPort 有三条"拿不准就整串检查"的分支, 各自单独钉死:
// 每一条都是"关键字只出现在主机部分"的写法 —— 一旦有人把其中一条放宽,
// 这条地址就会因为"主机部分被剥掉了"而从危险变成安全, 破坏性端点禁令就漏了一个口子。
//
//	authority 里有 '@' 但没有冒号   http://logout@a.com/x     (用户信息, 不去猜哪段是主机)
//	authority 里有 '%'              http://exit%2eorg/         (百分号编码的主机, 不去猜)
//	'[' 没有闭合                    http://[exit/x             (IPv6 写法残缺)
//
// 已有的 "https://user:pw@dropzone.example.com/home"、"https://%64rop.example.com/"、
// "https://[::1/logout" 三条关键字要么在路径里、要么带冒号, 放宽这三条分支它们照样能过,
// 所以拦不住这三种改法。
func TestIsDangerousKeepsWholeStringForOddAuthorities(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")
	for _, u := range []string{
		"http://logout@a.com/x",
		"http://exit%2eorg/",
		"http://[exit/x",
		// 同一分支的变体: 关键字换个位置、换个 scheme、带路径或查询串
		"https://drop@a.com/",
		"https://user@remove.example.com/home",
		"ftp://delete%2eexample.com/",
		"https://a.com%2fexit/",
		"https://[drop/",
		"https://[purge?x=1",
	} {
		if !cfg.IsDangerous(u) {
			t.Errorf("%s: 主机部分认不清, 必须整串检查, 关键字在其中就该判为破坏性", u)
		}
		if got := withoutHost(u); got != u {
			t.Errorf("withoutHost(%q) = %q, 主机部分不寻常时必须原样返回整串", u, got)
		}
		if got, want := cfg.IsDangerous(u), oldIsDangerous(u); got != want {
			t.Errorf("IsDangerous(%q) = %v, 期望和改动前一致 %v", u, got, want)
		}
	}
	// 对照: 同样的形状, 换成寻常主机、关键字不在别处, 照旧安全 —— 说明上面的判定来自
	// "认不清就整串检查", 不是这些形状本身被一概判危险。
	for _, u := range []string{
		"http://a.com/x",
		"http://a.com:8080/x",
		"http://[::1]/x",
		"http://[2001:db8::1]:8443/x",
	} {
		if cfg.IsDangerous(u) {
			t.Errorf("%s: 寻常的主机、路径里没有关键字, 不该判为破坏性", u)
		}
	}
}

// 对表: 在一大批 主机 x 路径 x 查询串 x 片段 的组合上比新旧两个实现,
// 证明唯一的行为差异是"主机名不再计入"。
//
// 三条断言:
//  1. 新实现的结果恰好等于"路径+查询串+片段里有没有关键字" (按构造已知);
//  2. 新实现绝不会把改动前判为安全的 URL 判成危险 (只放开, 不收紧);
//  3. 新旧结果不同的每一条, 都是"主机名带关键字, 而路径+查询串+片段里没有"。
func TestIsDangerousBeforeAfterTable(t *testing.T) {
	cfg := newDangerCfg(t, "https://a.com/")

	hosts := []string{
		"a.com", "www.a.com", "www.a.com:8443", "127.0.0.1:8080", "[::1]:9000", "[2001:db8::1]",
		"a-b.c_d.com", "xn--e1afmkfd.xn--p1ai", "例え.jp", "a.com:80", "a.com:",
	}
	for _, kw := range defaultDangerous {
		hosts = append(hosts, kw+"box.com", "www."+kw+".example.org:8080")
	}
	schemes := []string{"http://", "https://", "HTTP://"}

	paths := []string{
		"", "/", "/index.html", "/a/b/c", "/search", "/products/12", "/about-us", "/a;b=c", "/news/2026-09-05",
		"/dir/file.php", "/%E4%B8%AD%E6%96%87", "/a%2Fb", "/api/v1/users", "/static/app.js",
	}
	for _, kw := range defaultDangerous {
		paths = append(paths, "/"+kw, "/a/"+kw+"/1", "/x/"+kw+".do", "/"+strings.ToUpper(kw))
	}
	queries := []string{
		"", "?", "?a=1", "?a=1&b=2", "?q=hello+world", "?next=/home", "?p=%2Fa%2Fb", "?a=1;b=2",
		"?next=https://b.com/ok",
	}
	for _, kw := range defaultDangerous {
		queries = append(queries, "?"+kw+"=1", "?a="+kw, "?redirect=/"+strings.ToUpper(kw))
	}
	frags := []string{"", "#top", "#/route/logout"}

	total, flipped := 0, 0
	byKw := map[string]int{}
	for _, h := range hosts {
		for _, s := range schemes {
			for _, p := range paths {
				for _, q := range queries {
					for _, f := range frags {
						u := s + h + p + q + f
						total++
						rest := p + q + f
						wantNew := hasKeyword(rest)
						got, old := cfg.IsDangerous(u), oldIsDangerous(u)

						if got != wantNew {
							t.Fatalf("IsDangerous(%q) = %v, 路径+查询串+片段里有关键字=%v", u, got, wantNew)
						}
						if got && !old {
							t.Fatalf("IsDangerous(%q): 改动前是安全的, 现在变危险了 —— 只允许放开, 不许收紧", u)
						}
						if got != old {
							flipped++
							if !hasKeyword(h) || hasKeyword(rest) {
								t.Fatalf("IsDangerous(%q): 新旧不同, 但不是\"只有主机名带关键字\"", u)
							}
							for _, kw := range defaultDangerous {
								if strings.Contains(strings.ToLower(h), kw) {
									byKw[kw]++
									break
								}
							}
						}
					}
				}
			}
		}
	}
	if flipped == 0 {
		t.Fatal("一条差异都没有: 对表的语料没有覆盖到主机名带关键字的情形")
	}
	t.Logf("对表 %d 条 URL: 新旧不同 %d 条, 全部是\"仅主机名带关键字\"; 按关键字: %v", total, flipped, byKw)
}

// 关键字表本身没被动过: 它是破坏性端点禁令的全部内容。
func TestDefaultDangerousKeywordsUnchanged(t *testing.T) {
	want := "logout,signout,sign-out,log-out,exit,delete,remove,destroy,drop,purge,reset-password,deactivate,unsubscribe"
	if got := strings.Join(defaultDangerous, ","); got != want {
		t.Errorf("默认危险关键字变了:\n got %s\nwant %s", got, want)
	}
}

// 逐条列出 withoutHost 的输出, 便于一眼看出切在哪里。
func TestWithoutHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.com/x?y=1#z":       "/x?y=1#z",
		"https://a.com":               "",
		"https://a.com?x=1":           "?x=1",
		"https://a.com#f":             "#f",
		"http://a.com:8080/p":         "/p",
		"http://[::1]:8080/p":         "/p",
		"http://[::1]/p":              "/p",
		"http://a.com\\p":             "\\p",
		"HTTP://A.COM/P":              "/P",
		"https:///p":                  "/p",
		"https://例え.jp/p":             "/p",
		"https://a.com/go?u=http://b": "/go?u=http://b",
		"/go?u=http://b/x":            "/go?u=http://b/x",
		"a.com/p":                     "a.com/p",
		"https://u:p@a.com/p":         "https://u:p@a.com/p",
		"https://a.com:x/p":           "https://a.com:x/p",
	} {
		if got := withoutHost(in); got != want {
			t.Errorf("withoutHost(%q) = %q, 期望 %q", in, got, want)
		}
	}
}
