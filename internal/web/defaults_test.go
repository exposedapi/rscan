package web

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// 网页版表单里的默认值是写死在 app.js 里的, 跟 Go 这边的默认值是两份。
//
// 两份就会漂移, 而漂移的表现形式特别难查: 同一个目标, 命令行扫出来一个样,
// 网页版扫出来另一个样, 看上去像是扫描器不稳定, 实际只是两边的闸门开度不同。
// 这个测试把两份钉在一起, 改一处忘了另一处会当场报出来。
func TestWebUIDefaultsMatchGoDefaults(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatalf("读 ui/app.js 失败: %v", err)
	}
	src := string(b)

	cfg := config.Default()
	want := map[string]int{
		"depth":       cfg.MaxDepth,
		"maxPages":    cfg.MaxPages,
		"maxRequests": cfg.MaxRequests,
		"concurrency": cfg.Concurrency,
		// 每主机页数的默认值在 web 包里 (通配符专用), 不在 config.Default 里。
		"pagesPerHost": DefaultPagesPerHost,
	}

	for key, exp := range want {
		re := regexp.MustCompile(key + `\s*:\s*(\d+)`)
		m := re.FindStringSubmatch(src)
		if m == nil {
			t.Errorf("app.js 的 DEFAULTS 里找不到 %s", key)
			continue
		}
		got, err := strconv.Atoi(m[1])
		if err != nil {
			t.Errorf("%s 的值 %q 不是数字", key, m[1])
			continue
		}
		if got != exp {
			t.Errorf("%s: 网页版默认 %d, Go 这边默认 %d —— 两处对不上", key, got, exp)
		}
	}
}
