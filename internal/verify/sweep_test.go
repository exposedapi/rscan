package verify

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func mkProfile(t *testing.T, root, name string, age time.Duration) string {
	t.Helper()
	d := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Join(d, "Default", "Cache"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(d, "Default", "Cache", "data_0")
	if err := os.WriteFile(f, []byte("cache"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	for _, p := range []string{f, filepath.Join(d, "Default", "Cache"), filepath.Join(d, "Default"), d} {
		_ = os.Chtimes(p, old, old)
	}
	return d
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// 没人用的旧目录被清掉; 名字不对的、太新的不动。
func TestSweepRemovesStaleProfilesOnly(t *testing.T) {
	tmp := t.TempDir()
	stale := mkProfile(t, tmp, "chromedp-runner111", 3*time.Hour)
	fresh := mkProfile(t, tmp, "chromedp-runner222", 10*time.Second)
	other := mkProfile(t, tmp, "someone-elses-dir", 3*time.Hour)
	leftover := mkProfile(t, tmp, "chromedp-runner333.rscan-sweep", 3*time.Hour)

	n := sweepProfilesIn(tmp, time.Now)
	if exists(stale) || exists(leftover) {
		t.Errorf("没人用的旧目录应当被清掉: stale=%v leftover=%v", exists(stale), exists(leftover))
	}
	if !exists(fresh) {
		t.Error("刚建的目录可能是别的扫描刚起的浏览器, 不能动")
	}
	if !exists(other) {
		t.Error("名字不带 chromedp-runner 前缀的目录不能动")
	}
	if n != 2 {
		t.Errorf("应当清掉 2 个, 实际 %d", n)
	}
}

// 有进程占着目录里的文件 (浏览器运行期间的样子) 时绝不能删。
func TestSweepNeverTouchesADirInUse(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("占用判据只在 Windows 上有; 其他系统按最近修改时间判断, 见 TestSweepKeepsRecentlyModifiedProfilesOnUnix")
	}
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner444", 3*time.Hour)
	f, err := os.Open(filepath.Join(d, "Default", "Cache", "data_0")) // 和 Chrome 的缓存文件一样, 不放开删除权限
	if err != nil {
		t.Fatal(err)
	}

	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("目录里有文件被打开着, 不能清: removed=%d exists=%v", n, exists(d))
	}
	// 关掉之后就能清了。
	f.Close()
	if n := sweepProfilesIn(tmp, time.Now); n != 1 || exists(d) {
		t.Errorf("文件释放之后应当能清: removed=%d exists=%v", n, exists(d))
	}
}

// 非 Windows: 目录里最近有文件被改过就当作有人在用。
func TestSweepKeepsRecentlyModifiedProfilesOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 用占用判据")
	}
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner555", 3*time.Hour)
	now := time.Now()
	_ = os.Chtimes(filepath.Join(d, "Default", "Cache", "data_0"), now, now) // 缓存文件刚被写过
	_ = os.Chtimes(d, now.Add(-3*time.Hour), now.Add(-3*time.Hour))
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Errorf("里面有文件刚被改过, 不能清: removed=%d", n)
	}
}

// 一次清扫有数量上限, 不会无限拖下去。
func TestSweepIsBounded(t *testing.T) {
	tmp := t.TempDir()
	total := sweepMaxDirs + 25
	for i := 0; i < total; i++ {
		d := filepath.Join(tmp, profilePrefix+string(rune('a'+i%26))+time.Duration(i).String())
		_ = os.MkdirAll(d, 0o755)
		old := time.Now().Add(-3 * time.Hour)
		_ = os.Chtimes(d, old, old)
	}
	n := sweepProfilesIn(tmp, time.Now)
	if n > sweepMaxDirs {
		t.Errorf("一次最多处理 %d 个, 实际清了 %d", sweepMaxDirs, n)
	}
	left, _ := os.ReadDir(tmp)
	if len(left) == 0 {
		t.Error("超出上限的应当留给下一次")
	}
}

// 量目录大小: 递归累加, 不存在的目录按 0。
func TestDirSize(t *testing.T) {
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner666", 0)
	if got := dirSize(d); got != int64(len("cache")) {
		t.Errorf("dirSize = %d, 想要 %d", got, len("cache"))
	}
	if dirSize(filepath.Join(tmp, "nope")) != 0 || dirSize("") != 0 {
		t.Error("不存在的目录应当量出 0")
	}
}

// 删目录重试: 目录里的文件被占着时先删不掉, 释放之后能删。
func TestRemoveDirRetryEventuallyRemoves(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("文件被占着删不掉是 Windows 的行为")
	}
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner777", 0)
	f, err := os.Open(filepath.Join(d, "Default", "Cache", "data_0"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(400 * time.Millisecond)
		f.Close()
	}()
	removeDirRetry(d)
	if exists(d) {
		t.Error("文件释放之后重试应当能删掉")
	}
}

func TestWaitProcessExit(t *testing.T) {
	if !waitProcessExit(0, time.Second) {
		t.Error("进程号 0 (没有进程) 应当立刻返回已退出")
	}
	if pidAlive(os.Getpid()) != true {
		t.Error("本进程当然是活的")
	}
	if waitProcessExit(os.Getpid(), 120*time.Millisecond) {
		t.Error("本进程还活着, 等不到它退出")
	}
}
