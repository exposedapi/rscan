package crawler

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// 后备解析器里"栈中每个标签名打开了几个"的计数表 (open) 必须随弹栈清理: 计数归零就删键。
//
// 恶意页面: 先把栈顶到 520 层逼 html.Parse 报错进后备, 再来 29 万个互不相同的标签名 (撞上节点数上限被截断, map 最多涨到上限那么多个名字) <t000001>x</t000001> ……
// 每个开了又关。不删键的话 map 只增不减, 一路涨到节点数上限 (实测多分配 14 MB); 删了, 它始终只有栈里真正打开的那几个名字。
//
// 判据是分配量, 不看耗时, 结果是确定的: 对照页和测试页逐字节等长 —— 对照页 29 万次用同一个标签名,
// 测试页 29 万个互不相同的名字 (宽度固定, 字符串分配一样大), 唯一的差别就是 map 要不要装 29 万个键。
func TestFallbackOpenCountMapIsCleanedUp(t *testing.T) {
	deep := strings.Repeat("<div>", 520) + strings.Repeat("</div>", 520)
	build := func(unique bool) []byte {
		var sb strings.Builder
		sb.WriteString(deep)
		for i := 0; i < 290000; i++ {
			n := i
			if !unique {
				n = 0
			}
			fmt.Fprintf(&sb, "<t%06d>x</t%06d>", n, n)
		}
		return []byte(sb.String())
	}
	alloc := func(body []byte) uint64 {
		best := ^uint64(0)
		for r := 0; r < 3; r++ {
			runtime.GC()
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			doc, res := parseBounded(body)
			runtime.ReadMemStats(&b)
			// 29 万对标签 (每对两个节点) 远超节点数上限, 后备树会在 maxFallbackNodes 处截断 —— 这正是要的:
			// map 能涨到的最大规模就是上限那么多个互不相同的名字。
			if doc == nil || !res.truncated {
				t.Fatalf("用例失效: doc=%v truncated=%v", doc != nil, res.truncated)
			}
			if d := b.TotalAlloc - a.TotalAlloc; d < best {
				best = d
			}
		}
		return best
	}
	same, uniq := alloc(build(false)), alloc(build(true))
	t.Logf("同名 %.1f MB, 29 万个不同名字 %.1f MB", float64(same)/1e6, float64(uniq)/1e6)
	// 不同名字的 map 键如果不删, 多出 14 MB 左右; 留 6 MB 的余量给计数噪声
	if uniq > same+6<<20 {
		t.Errorf("open 计数表没有随弹栈清理: 不同名字比同名多分配 %.1f MB", float64(uniq-same)/1e6)
	}
}

// 删键不能改变语义: 名字归零后再来的结束标签是孤立的 (忽略), 名字重新打开后又能正常匹配。
func TestFallbackOpenCountReopenAfterCleanup(t *testing.T) {
	in := `<div><b>1</b></b><b>2</b></div><b>3</b></b>`
	doc, _ := parseBounded([]byte(in))
	if got, want := strings.TrimSpace(dumpTree(doc)), `div(b(1) b(2)) b(3)`; got != want {
		t.Errorf("得到 %s, 期望 %s", got, want)
	}
}
