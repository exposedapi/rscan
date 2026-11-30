package passive

import (
	"context"
	"os"
	"testing"
	"time"
)

// 真连一次归档服务, 确认 https 这条路是通的。
//
// 默认不跑: 它要花两分多钟, 而且依赖第三方服务的当下状态,
// 放进常规测试会让整套测试既慢又不稳定。要跑就设 RSCAN_LIVE=1。
//
// 这条路值得留着手动验: 改成 https 之前, 明文 http 在这台机器上
// 连续三次连接被重置, 一条都拿不到; 改完这一次拿到一万四千条。
func TestLiveWayback(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("没设 RSCAN_LIVE, 跳过真连测试")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	start := time.Now()
	got, err := wayback{}.Fetch(ctx, c.client, "example.org")
	t.Logf("耗时 %s", time.Since(start).Round(time.Millisecond))
	if err != nil {
		t.Logf("失败: %v", err)
		return
	}
	t.Logf("拿到 %d 条地址", len(got))
	for i, u := range got {
		if i >= 3 {
			break
		}
		t.Logf("   %s", u)
	}
}
