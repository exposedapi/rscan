//go:build windows

package verify

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 真浏览器的优先级探针 (短模式跳过, 只在加锁的单独运行里跑): 开启前 / 重叠期间 / 恢复后各取一次浏览器进程树
// 每个进程的优先级类。要求: 重叠期间没有进程高于"低于正常"; 开启前就是 IDLE 的进程绝不被抬高;
// 恢复后 IDLE 的仍是 IDLE, 主进程回到开启前的类。

func classTable(root int) map[uint32]uint32 {
	table := processTable()
	kids := map[uint32][]uint32{}
	for pid, ppid := range table {
		kids[ppid] = append(kids[ppid], pid)
	}
	out := map[uint32]uint32{}
	var walk func(p uint32)
	walk = func(p uint32) {
		if _, seen := out[p]; seen {
			return
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p)
		if err != nil {
			return
		}
		c, err := windows.GetPriorityClass(h)
		windows.CloseHandle(h)
		if err != nil {
			return
		}
		out[p] = c
		for _, k := range kids[p] {
			walk(k)
		}
	}
	walk(uint32(root))
	return out
}

func className(c uint32) string {
	switch c {
	case windows.IDLE_PRIORITY_CLASS:
		return "Idle"
	case windows.BELOW_NORMAL_PRIORITY_CLASS:
		return "BelowNormal"
	case windows.NORMAL_PRIORITY_CLASS:
		return "Normal"
	case windows.ABOVE_NORMAL_PRIORITY_CLASS:
		return "AboveNormal"
	case windows.HIGH_PRIORITY_CLASS:
		return "High"
	}
	return fmt.Sprintf("0x%x", c)
}

func summarize(m map[uint32]uint32) string {
	cnt := map[string]int{}
	for _, c := range m {
		cnt[className(c)]++
	}
	var parts []string
	for k, v := range cnt {
		parts = append(parts, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}

func TestOverlapLowPriorityRealBrowserNeverRaises(t *testing.T) {
	if testing.Short() {
		t.Skip("需要启动 Chrome, 跳过短模式")
	}
	b, base, _ := newBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	root := b.pool.currentPID()
	if root == 0 {
		t.Skip("取不到浏览器主进程号")
	}
	visit := func(n int) {
		for i := 0; i < n; i++ {
			if _, err := b.Visit(ctx, fmt.Sprintf("%s/reflect/text?q=a%d", base, i), ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	visit(3)
	time.Sleep(500 * time.Millisecond)
	before := classTable(root)
	t.Logf("开启前:   %s (共 %d 个进程)", summarize(before), len(before))

	b.SetOverlapLowPriority(true)
	visit(4)
	time.Sleep(2*prioPollEvery + 500*time.Millisecond) // 让轮询把新生的渲染进程也降下来
	during := classTable(root)
	t.Logf("重叠期间: %s (共 %d 个进程)", summarize(during), len(during))

	for pid, c := range during {
		if prioRank(c) > prioRank(windows.BELOW_NORMAL_PRIORITY_CLASS) {
			t.Errorf("重叠期间进程 %d 仍是 %s", pid, className(c))
		}
		if old, ok := before[pid]; ok && old == windows.IDLE_PRIORITY_CLASS && c != windows.IDLE_PRIORITY_CLASS {
			t.Errorf("进程 %d 开启前是 Idle, 重叠期间被抬成了 %s", pid, className(c))
		}
	}

	b.SetOverlapLowPriority(false)
	time.Sleep(300 * time.Millisecond)
	after := classTable(root)
	t.Logf("恢复之后: %s (共 %d 个进程)", summarize(after), len(after))
	for pid, old := range before {
		now, alive := after[pid]
		if !alive {
			continue
		}
		if old == windows.IDLE_PRIORITY_CLASS && now != windows.IDLE_PRIORITY_CLASS {
			t.Errorf("进程 %d 开启前是 Idle, 恢复后是 %s", pid, className(now))
		}
		if pid == uint32(root) && now != old {
			t.Errorf("主进程恢复后应当回到 %s, 实际 %s", className(old), className(now))
		}
	}
	// 停轮询之后新起的进程不受影响
	visit(2)
	time.Sleep(200 * time.Millisecond)
	late := classTable(root)
	for pid, c := range late {
		if _, known := before[pid]; !known && c == windows.BELOW_NORMAL_PRIORITY_CLASS {
			t.Logf("恢复后新进程 %d 是 BelowNormal (浏览器自己的选择, 不是我们设的)", pid)
		}
	}
}
