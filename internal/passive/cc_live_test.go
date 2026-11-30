package passive

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveCommonCrawl(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("没设 RSCAN_LIVE")
	}
	domain := os.Getenv("PROBE_DOMAIN")
	needle := os.Getenv("PROBE_NEEDLE")
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Second)
	defer cancel()

	if all, e := ccCollections(ctx, c.client); e == nil {
		t.Logf("选中批次: %v", spreadCollections(all, ccMaxCollections, ccYearGap))
	}
	start := time.Now()
	got, err := commonCrawl{}.Fetch(ctx, c.client, domain)
	t.Logf("耗时 %s", time.Since(start).Round(time.Second))
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	t.Logf("拿到 %d 条地址", len(got))

	withQ, eps := 0, map[string]bool{}
	for _, u := range got {
		if strings.Contains(u, "?") {
			withQ++
		}
		if i := strings.IndexByte(u, '?'); i > 0 {
			eps[u[:i]] = true
		} else {
			eps[u] = true
		}
	}
	t.Logf("带参数的 %d 条 (%d%%), 不同端点 %d 个", withQ, withQ*100/max1(len(got)), len(eps))

	if needle != "" {
		n := 0
		for _, u := range got {
			if strings.Contains(strings.ToLower(u), strings.ToLower(needle)) {
				if n < 3 {
					t.Logf("  命中 %s", u[:min1(len(u), 130)])
				}
				n++
			}
		}
		t.Logf("包含 %q 的地址: %d 条", needle, n)
	}
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}
func min1(a, b int) int {
	if a < b {
		return a
	}
	return b
}
