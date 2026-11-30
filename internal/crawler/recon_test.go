package crawler

import (
	"strings"
	"testing"
)

// TestMineEndpointsAssociatesParams 覆盖真实案例里的 URL 拼接写法。
//
// 这段代码来自一个真实站点的打包产物。漏洞参数 ark 既不在任何链接里,
// 也不在任何表单里, 只出现在这一处 URL 拼接中。
// 光挖路径会漏掉参数, 光挖参数又不知道它属于哪个端点, 两者必须一起读。
func TestMineEndpointsAssociatesParams(t *testing.T) {
	js := `return "http://".concat(window.location.host,"/in/imageReader.xhtml?id=")` +
		`.concat(i.replace("h::","")).concat(a?"&ark=/ark:/".concat(a):"")` +
		`.concat(p?"&highlight=".concat(p):"")`

	eps := MineEndpoints(js)
	var found *MinedEndpoint
	for i := range eps {
		if strings.Contains(eps[i].Path, "imageReader") {
			found = &eps[i]
		}
	}
	if found == nil {
		t.Fatalf("应当读出 imageReader 端点, 实际 %+v", eps)
	}
	for _, want := range []string{"id", "ark", "highlight"} {
		hit := false
		for _, p := range found.Params {
			if p == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("端点应当关联参数 %s, 实际 %v", want, found.Params)
		}
	}
}

// TestMineEndpointsDoesNotCrossCode 验证参数关联不会串到下一段代码。
func TestMineEndpointsDoesNotCrossCode(t *testing.T) {
	js := `var a = "/api/first?x=";` + strings.Repeat(" ", 20) + `var b = "/api/second?y=";`
	eps := MineEndpoints(js)
	for _, e := range eps {
		if strings.Contains(e.Path, "first") {
			for _, p := range e.Params {
				if p == "y" {
					t.Errorf("第一个端点不应关联到第二个端点的参数: %+v", e)
				}
			}
		}
	}
}

func TestMineEndpointsSkipsStaticAssets(t *testing.T) {
	js := `var a = "/static/app.js?v="; var b = "/img/logo.png?w=";`
	if eps := MineEndpoints(js); len(eps) != 0 {
		t.Errorf("静态资源不应作为端点: %+v", eps)
	}
}

func TestMinePathsSkipsStaticAssets(t *testing.T) {
	js := `var h = location.hash; var urls = ["/api/user", "/static/x.css", "/a/b.png", "/search?q="];`
	paths := MinePaths(js)
	for _, p := range paths {
		if hasStaticSuffix(p) {
			t.Errorf("静态资源不应进入抓取队列: %s", p)
		}
	}
	hit := false
	for _, p := range paths {
		if p == "/api/user" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("正常接口路径应当挖出来, 实际 %v", paths)
	}
}

// TestRobotsPathExtraction 验证从 robots.txt 里读出路径。
// Disallow 条目常常直接暴露后台和导出接口这类没有入口的地方。
func TestRobotsPathExtraction(t *testing.T) {
	body := "User-agent: *\n" +
		"Disallow: /admin/\n" +
		"Disallow: /internal/export\n" +
		"Allow: /public\n" +
		"Disallow: /*.json$\n" +
		"Sitemap: https://a.example.com/sitemap.xml\n"

	var paths []string
	for _, m := range robotsPathRe.FindAllStringSubmatch(body, 100) {
		paths = append(paths, m[1])
	}
	for _, want := range []string{"/admin/", "/internal/export", "/public"} {
		hit := false
		for _, p := range paths {
			if p == want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("应当读出路径 %s, 实际 %v", want, paths)
		}
	}

	sm := robotsSitemapRe.FindAllStringSubmatch(body, 10)
	if len(sm) != 1 || sm[0][1] != "https://a.example.com/sitemap.xml" {
		t.Errorf("应当读出 sitemap 声明, 实际 %v", sm)
	}
}

// TestSitemapLocExtraction 验证从 sitemap 里读出地址。
func TestSitemapLocExtraction(t *testing.T) {
	body := `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
	<url><loc>https://a.example.com/page1</loc><lastmod>2024-01-01</lastmod></url>
	<url><loc>  https://a.example.com/page2?id=5  </loc></url>
	</urlset>`
	ms := sitemapLocRe.FindAllStringSubmatch(body, 100)
	if len(ms) != 2 {
		t.Fatalf("应当读出 2 条地址, 实际 %d", len(ms))
	}
	if strings.TrimSpace(ms[1][1]) != "https://a.example.com/page2?id=5" {
		t.Errorf("地址应当去掉首尾空白, 实际 %q", ms[1][1])
	}
}

// TestNetworkRequestFiltering 验证运行期请求只跟进有价值的类型。
func TestNetworkRequestFiltering(t *testing.T) {
	for _, tc := range []struct {
		typ  string
		want bool
	}{
		{"XHR", true}, {"Fetch", true}, {"Document", true},
		{"Image", false}, {"Stylesheet", false}, {"Font", false},
		{"Media", false}, {"Script", false},
	} {
		if usefulResourceTypes[tc.typ] != tc.want {
			t.Errorf("资源类型 %s 的跟进判断应为 %v", tc.typ, tc.want)
		}
	}
}
