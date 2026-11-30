package crawler

import (
	"os"
	"testing"
)

// 拿真实脚本验一遍。跑不到文件就跳过, 不让它成为 CI 的硬依赖。
func TestMineRealMiloJS(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("RSCAN_REAL_JS"))
	if err != nil {
		t.Skip("没给 RSCAN_REAL_JS, 跳过")
	}
	hs := MineMessageHandlers(string(b))
	t.Logf("挖出 %d 个 message 处理器", len(hs))
	for i, h := range hs {
		t.Logf("  #%d 检查来源=%v  接收点=%v  字段=%v  风险线索=%v",
			i+1, h.ChecksOrigin, h.Sinks, h.Fields, h.Risky())
	}
}
