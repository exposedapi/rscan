package crawler

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

// 拿真实页面量扩链效果。跑不到文件就跳过, 不做 CI 的硬依赖。
func TestExtractRealPage(t *testing.T) {
	path := os.Getenv("RSCAN_REAL_HTML")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skip("没给 RSCAN_REAL_HTML, 跳过")
	}
	base, _ := url.Parse(os.Getenv("RSCAN_REAL_BASE"))
	info := Extract(base, b)

	hosts := map[string]bool{}
	for _, l := range info.Links {
		if u, err := url.Parse(l); err == nil {
			hosts[u.Hostname()] = true
		}
	}
	t.Logf("抓到链接 %d 条, 涉及 %d 个不同主机", len(info.Links), len(hosts))
	var names []string
	for h := range hosts {
		names = append(names, h)
	}
	if len(names) > 12 {
		names = names[:12]
	}
	t.Logf("主机样例: %s", strings.Join(names, " "))
}
