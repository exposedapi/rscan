package fingerprint

import (
	"net/http"
	"strings"
	"testing"
)

// TestDetectsWSO2FromFaultJSON 覆盖真实案例。
//
// 目标主机的根路径返回这段 JSON, 页面上没有任何链接、表单或脚本,
// 爬虫走到这里就断了。但这段错误结构本身就是证据: 它是 WSO2 的标准输出。
// 认出产品之后才知道去哪里找入口, 漏洞所在的端点就是这么发现的。
func TestDetectsWSO2FromFaultJSON(t *testing.T) {
	body := `{"fault":{"code":404,"type":"Status report","message":"Not Found",` +
		`"description":"The requested resource is not available."}}`
	got := Detect(http.Header{}, body)
	if _, ok := got["WSO2"]; !ok {
		t.Fatalf("应当识别出 WSO2, 实际 %v", got)
	}

	entries := EntriesFor("WSO2")
	if len(entries) == 0 {
		t.Fatal("WSO2 应当有已知入口")
	}
	var found *Entry
	for i := range entries {
		if entries[i].Path == "/authenticationendpoint/error.do" {
			found = &entries[i]
		}
	}
	if found == nil {
		t.Fatal("应当收录 authenticationendpoint/error.do")
	}
	hit := false
	for _, p := range found.Params {
		if p == "statusMsg" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("该入口应当关联 statusMsg 参数, 实际 %v", found.Params)
	}
}

func TestDetectsFromHeaders(t *testing.T) {
	cases := []struct {
		name   string
		header string
		value  string
		want   string
	}{
		{"Tomcat", "Server", "Apache-Coyote/1.1", "Tomcat"},
		{"Jenkins", "X-Jenkins", "2.440.1", "Jenkins"},
		{"Drupal", "X-Generator", "Drupal 10 (https://www.drupal.org)", "Drupal"},
		{"ASP.NET", "X-AspNet-Version", "4.0.30319", "ASPNET"},
		{"Rails", "X-Runtime", "0.021", "Rails"},
		{"Liferay", "Liferay-Portal", "Liferay DXP", "Liferay"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := http.Header{}
			h.Set(c.header, c.value)
			got := Detect(h, "")
			if _, ok := got[c.want]; !ok {
				t.Errorf("应当识别出 %s, 实际 %v", c.want, got)
			}
		})
	}
}

func TestDetectsFromCookie(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "csrftoken=abc123; Path=/")
	if _, ok := Detect(h, "")["Django"]; !ok {
		t.Error("csrftoken Cookie 应当识别为 Django")
	}
}

// TestNoFalsePositiveOnPlainPage 验证普通页面不会被硬套上某个产品。
//
// 误判的代价很实在: 一旦认错产品, 就会去请求一批根本不存在的路径,
// 请求预算白白浪费, 报告里还会出现莫名其妙的端点。
func TestNoFalsePositiveOnPlainPage(t *testing.T) {
	body := "<html><head><title>公司官网</title></head><body>" +
		strings.Repeat("<p>一些正常的正文内容, 里面提到了 status 和 error 这些普通词。</p>", 50) +
		"</body></html>"
	h := http.Header{}
	h.Set("Server", "nginx")
	if got := Detect(h, body); len(got) != 0 {
		t.Errorf("普通页面不应识别出任何产品, 实际 %v", got)
	}
}

// TestBodyScanIsBounded 验证只扫正文开头一段。
func TestBodyScanIsBounded(t *testing.T) {
	body := strings.Repeat("x", 200<<10) + "wp-content"
	if got := Detect(http.Header{}, body); len(got) != 0 {
		t.Errorf("超出扫描窗口的内容不应参与识别, 实际 %v", got)
	}
}

// TestEveryTechHasEntries 验证收录的产品都有对应入口。
func TestEveryTechHasEntries(t *testing.T) {
	for _, tech := range KnownTechs() {
		if len(EntriesFor(tech)) == 0 {
			t.Errorf("%s 没有任何已知入口, 收录它没有意义", tech)
		}
	}
	if TotalEntries() < 20 {
		t.Errorf("入口总数偏少: %d", TotalEntries())
	}
}

// TestEntryPathsAreAbsolute 验证入口路径都是站内绝对路径。
func TestEntryPathsAreAbsolute(t *testing.T) {
	for _, tech := range KnownTechs() {
		for _, e := range EntriesFor(tech) {
			if !strings.HasPrefix(e.Path, "/") {
				t.Errorf("%s 的入口 %q 应当以斜杠开头", tech, e.Path)
			}
			if strings.Contains(e.Path, "?") {
				t.Errorf("%s 的入口 %q 不应带查询串, 参数写在 Params 里", tech, e.Path)
			}
		}
	}
}
