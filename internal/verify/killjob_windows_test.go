//go:build windows

package verify

import (
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// childrenOf 列出 root 的直接子进程号 (测试用: 确认进程树真的起来了)。
func childrenOf(root uint32) []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []uint32
	if err := windows.Process32First(snap, &e); err != nil {
		return nil
	}
	for {
		if e.ParentProcessID == root {
			out = append(out, e.ProcessID)
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			break
		}
	}
	return out
}

// 作业句柄一关, 放进作业里的主进程和它之后新生的子进程就跟着死 —— 这是"扫描进程被强杀时
// 浏览器不留孤儿"的依据。用 cmd 先等一秒再起一个长时间睡眠的 ping, 代替浏览器主进程
// 和它在启动之后才创建的子进程。
func TestKillJobKillsTheProcessAndItsLaterChildrenWhenTheHandleCloses(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping -n 2 127.0.0.1 >NUL & ping -n 120 127.0.0.1 >NUL")
	if err := cmd.Start(); err != nil {
		t.Skipf("起不来测试用的子进程: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	pid := cmd.Process.Pid

	j, err := newKillJob()
	if err != nil {
		t.Fatalf("创建作业对象失败: %v", err)
	}
	t.Cleanup(j.close)
	if err := j.assignTree(pid); err != nil {
		t.Skipf("当前环境不允许把进程加进作业 (可能被外层作业限制): %v", err)
	}

	// 等第二个 ping (放进作业之后才创建的子进程) 出现: 第一个 ping 要花约一秒。
	started := time.Now()
	var kids []uint32
	for {
		kids = childrenOf(uint32(pid))
		if len(kids) > 0 && time.Since(started) > 1500*time.Millisecond {
			break
		}
		if time.Since(started) > 8*time.Second {
			t.Skip("测试用的进程树没有起来")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !pidAlive(pid) {
		t.Fatal("加进作业不该杀掉进程")
	}

	j.close() // 模拟我们这个进程死了: 系统替我们关掉句柄

	for _, p := range append([]uint32{uint32(pid)}, kids...) {
		if !waitProcessExit(int(p), 5*time.Second) {
			t.Errorf("作业关闭之后进程 %d 还活着", p)
		}
	}
}

// 不在作业里的进程不受影响: 一个进程加进作业, 另一个不加; 关作业后前者死、后者活。
func TestKillJobLeavesOtherProcessesAlone(t *testing.T) {
	inJob := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	bystander := exec.Command("ping.exe", "-n", "60", "127.0.0.1")
	if err := inJob.Start(); err != nil {
		t.Skip(err)
	}
	if err := bystander.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = inJob.Process.Kill(); _ = bystander.Process.Kill() })

	j, err := newKillJob()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	if err := j.assignTree(inJob.Process.Pid); err != nil {
		t.Skipf("当前环境不允许把进程加进作业: %v", err)
	}
	j.close()
	if !waitProcessExit(inJob.Process.Pid, 5*time.Second) {
		t.Error("作业里的进程应当随作业关闭而终止")
	}
	if !pidAlive(bystander.Process.Pid) {
		t.Error("没加进作业的进程被连带杀了")
	}
}

// 给一个不存在的进程号: 报错, 不 panic。
func TestBindToKillJobWithBadPidFailsQuietly(t *testing.T) {
	if err := bindToKillJob(0x7ffffff0); err == nil {
		t.Log("不存在的进程号居然加进去了 (环境特殊), 只要不崩就行")
	}
}
