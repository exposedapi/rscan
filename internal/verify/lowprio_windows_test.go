//go:build windows

package verify

import (
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func classOfPID(t *testing.T, pid uint32) uint32 {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("打不开进程 %d: %v", pid, err)
	}
	defer windows.CloseHandle(h)
	c, err := windows.GetPriorityClass(h)
	if err != nil {
		t.Fatalf("取优先级失败: %v", err)
	}
	return c
}

func setClassPID(t *testing.T, pid, cls uint32) {
	t.Helper()
	h, err := windows.OpenProcess(windows.PROCESS_SET_INFORMATION|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		t.Fatalf("打不开进程 %d: %v", pid, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.SetPriorityClass(h, cls); err != nil {
		t.Fatalf("设优先级失败: %v", err)
	}
}

func startPing(t *testing.T) uint32 {
	t.Helper()
	cmd := exec.Command("ping.exe", "-n", "120", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skipf("起不来测试用的子进程: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return uint32(cmd.Process.Pid)
}

// fakeTree 让 prioCtl 把一组真实存在的进程当成 root 的后代 (不依赖浏览器, 也不依赖子进程的起止时机)。
// 这些进程都在 root 之后创建, 所以创建时间的核对会放行它们。
type fakeTree struct {
	mu   sync.Mutex
	kids map[uint32]uint32 // 子 -> 父
}

func (f *fakeTree) add(child, parent uint32) {
	f.mu.Lock()
	if f.kids == nil {
		f.kids = map[uint32]uint32{}
	}
	f.kids[child] = parent
	f.mu.Unlock()
}

func (f *fakeTree) list() map[uint32]uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uint32]uint32{}
	for k, v := range f.kids {
		out[k] = v
	}
	return out
}

func useFastPoll(t *testing.T) {
	old := prioPollEvery
	prioPollEvery = 80 * time.Millisecond
	t.Cleanup(func() { prioPollEvery = old })
}

func waitClass(t *testing.T, pid, want uint32, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if classOfPID(t, pid) == want {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("进程 %d 优先级应当是 0x%x, 实际 0x%x", pid, want, classOfPID(t, pid))
}

// 纯降低: 高于"低于正常"的被降下来, IDLE 的原样不动, 不在树里的不动;
// 重叠期里新生的进程也会被降 (轮询); 恢复时每个都设回原来的类, 后来才出现的 NORMAL 也还原成 NORMAL,
// 中途被浏览器自己改过的 (这里模拟成改去 IDLE) 保持不变。
func TestOverlapLowPriorityIsPureLoweringAndRestoresExactly(t *testing.T) {
	useFastPoll(t)
	root := startPing(t) // 当作浏览器主进程
	normalKid := startPing(t)
	idleKid := startPing(t)
	aboveKid := startPing(t)
	stranger := startPing(t) // 不属于这棵树
	if classOfPID(t, root) != windows.NORMAL_PRIORITY_CLASS {
		t.Skip("测试进程起始优先级不是 NORMAL")
	}
	setClassPID(t, idleKid, windows.IDLE_PRIORITY_CLASS)
	setClassPID(t, aboveKid, windows.ABOVE_NORMAL_PRIORITY_CLASS)

	var tree fakeTree
	for _, k := range []uint32{normalKid, idleKid, aboveKid} {
		tree.add(k, root)
	}
	var c prioCtl
	c.listProcs = tree.list
	c.set(int(root), true, nil)

	if got := classOfPID(t, root); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("主进程应当低于正常, 实际 0x%x", got)
	}
	if got := classOfPID(t, normalKid); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("NORMAL 的后代应当被降, 实际 0x%x", got)
	}
	if got := classOfPID(t, aboveKid); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("ABOVE_NORMAL 的后代应当被降, 实际 0x%x", got)
	}
	if got := classOfPID(t, idleKid); got != windows.IDLE_PRIORITY_CLASS {
		t.Fatalf("IDLE 的后代绝不能被抬高, 实际 0x%x", got)
	}
	if got := classOfPID(t, stranger); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("不在树里的进程不该被动, 实际 0x%x", got)
	}

	// 重叠期里新生的进程 (以 NORMAL 创建): 轮询把它降下来
	late := startPing(t)
	tree.add(late, root)
	waitClass(t, late, windows.BELOW_NORMAL_PRIORITY_CLASS, 3*time.Second)

	// 浏览器自己在重叠期里把一个进程改去 IDLE: 恢复时不能被我们改回
	setClassPID(t, normalKid, windows.IDLE_PRIORITY_CLASS)

	c.set(int(root), true, nil) // 重复开启是空操作
	c.set(int(root), false, nil)

	want := map[uint32]uint32{
		root:      windows.NORMAL_PRIORITY_CLASS,
		aboveKid:  windows.ABOVE_NORMAL_PRIORITY_CLASS,
		idleKid:   windows.IDLE_PRIORITY_CLASS,
		late:      windows.NORMAL_PRIORITY_CLASS,
		normalKid: windows.IDLE_PRIORITY_CLASS, // 浏览器自己改的, 保持
		stranger:  windows.NORMAL_PRIORITY_CLASS,
	}
	for pid, w := range want {
		if got := classOfPID(t, pid); got != w {
			t.Errorf("进程 %d 恢复后应当是 0x%x, 实际 0x%x", pid, w, got)
		}
	}
	c.set(int(root), false, nil) // 重复关闭也是空操作

	// 关闭之后不再有轮询: 新进程不会被降
	after := startPing(t)
	tree.add(after, root)
	time.Sleep(4 * prioPollEvery)
	if got := classOfPID(t, after); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("关闭后不该再降优先级, 实际 0x%x", got)
	}
}

// 进程号复用防护: 创建时间早于根进程的 "后代" 不算后代; 根进程的创建时间对不上就不再处理。
func TestOverlapLowPriorityIgnoresPidReuseLookalikes(t *testing.T) {
	old := startPing(t) // 比根进程早创建
	time.Sleep(50 * time.Millisecond)
	root := startPing(t)
	var tree fakeTree
	tree.add(old, root) // 假装它是根的子进程: 但它比根还早创建
	var c prioCtl
	c.listProcs = tree.list
	c.set(int(root), true, nil)
	if got := classOfPID(t, old); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("创建时间早于根的进程不该被动: 0x%x", got)
	}
	if got := classOfPID(t, root); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("根应当被降: 0x%x", got)
	}
	// 根被换成了另一个进程 (模拟进程号复用): 记录里的创建时间对不上, 之后不再处理
	c.mu.Lock()
	r := c.roots[root]
	r.created++
	c.roots[root] = r
	c.mu.Unlock()
	late := startPing(t)
	tree.add(late, root)
	time.Sleep(3 * prioPollEvery)
	c.mu.Lock()
	c.scanLocked()
	n := len(c.roots)
	c.mu.Unlock()
	if n != 0 {
		t.Fatalf("创建时间对不上的根应当被丢弃, 还剩 %d", n)
	}
	if got := classOfPID(t, late); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("被丢弃的根之后的后代不该被动: 0x%x", got)
	}
	c.set(0, false, nil)
	if got := classOfPID(t, root); got != windows.NORMAL_PRIORITY_CLASS {
		t.Fatalf("已降过的根在关闭时应当还原: 0x%x", got)
	}
}

// 浏览器回收出新一代时, 新主进程也纳入; 关闭时全部还原。
func TestOverlapLowPriorityFollowsNewGeneration(t *testing.T) {
	useFastPoll(t)
	root1 := startPing(t)
	root2 := startPing(t)
	var c prioCtl
	c.listProcs = func() map[uint32]uint32 { return nil }
	c.onNewGen(int(root2)) // 没开启时什么都不做
	if classOfPID(t, root2) != windows.NORMAL_PRIORITY_CLASS {
		t.Fatal("未开启时不该降级")
	}
	c.listProcs = (&fakeTree{kids: map[uint32]uint32{}}).list
	c.set(int(root1), true, nil)
	c.onNewGen(int(root2))
	if got := classOfPID(t, root2); got != windows.BELOW_NORMAL_PRIORITY_CLASS {
		t.Fatalf("新一代主进程应当被降级: 0x%x", got)
	}
	c.set(0, false, nil)
	for _, pid := range []uint32{root1, root2} {
		if got := classOfPID(t, pid); got != windows.NORMAL_PRIORITY_CLASS {
			t.Errorf("进程 %d 应当恢复: 0x%x", pid, got)
		}
	}
}

// 烟测: pid 不存在、pid 为 0 都不崩, 重复开关与 close 之后不遗留限制; 用真实的进程表也能走通。
func TestOverlapLowPrioritySmokeWithBadPIDs(t *testing.T) {
	var c prioCtl
	c.set(0, true, nil)
	c.onNewGen(0)
	c.onNewGen(0x7ffffff0) // 不存在的进程号
	c.set(0x7ffffff0, false, nil)
	c.close()

	// 真实进程表 (不带假的 listProcs): 以自己为根跑一轮扫描再恢复, 不应出错
	// (测试进程本身会被降到低于正常, 恢复后还原)。
	var d prioCtl
	self := uint32(windows.GetCurrentProcessId())
	before := classOfPID(t, self)
	d.set(int(self), true, nil)
	d.set(int(self), false, nil)
	if got := classOfPID(t, self); got != before {
		t.Fatalf("自身优先级应当原样恢复: before=0x%x after=0x%x", before, got)
	}
}
