package passive

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLivePerHost(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("没设 RSCAN_LIVE")
	}
	hosts := strings.Split(os.Getenv("PROBE_HOSTS"), ",")
	needle := os.Getenv("PROBE_NEEDLE")
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Second)
	defer cancel()

	start := time.Now()
	res := FetchPerHost(ctx, c.Client(), hosts)
	urls, st := Summarize(res)
	t.Logf("耗时 %s", time.Since(start).Round(time.Second))
	for _, r := range res {
		status := "完整"
		if r.Err != nil {
			status = "失败: " + r.Err.Error()
		} else if r.Pages > perHostFullPages {
			status = "太大, 留给域级抽样"
		}
		t.Logf("  %-30s %5d 页  %6d 条  %s", r.Host, r.Pages, len(r.URLs), status)
	}
	t.Logf("汇总: 查 %d, 完整 %d, 太大 %d, 失败 %d, 共 %d 条",
		st.Queried, st.Complete, st.TooBig, st.Failed, st.URLs)
	if needle != "" {
		n := 0
		for _, u := range urls {
			if strings.Contains(u, needle) {
				if n < 3 {
					t.Logf("  命中 %s", u)
				}
				n++
			}
		}
		t.Logf("包含 %q 的地址: %d 条", needle, n)
	}
}
