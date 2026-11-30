//go:build windows

package verify

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func openShared(t *testing.T, p string, flags uint32) syscall.Handle {
	t.Helper()
	pp, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(pp, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, flags, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Chrome 的缓存文件是以"允许别人删除"的方式打开的 (FILE_SHARE_DELETE)。占用判据对这种打开
// 方式也必须成立 —— 否则清扫会把正在运行的浏览器的目录改走。
func TestSweepNeverTouchesADirWithShareDeleteHandles(t *testing.T) {
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner888", 3*time.Hour)
	file := filepath.Join(d, "Default", "Cache", "data_0")

	h := openShared(t, file, syscall.FILE_ATTRIBUTE_NORMAL)
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("目录里有文件被以 SHARE_DELETE 方式打开着, 不能清: removed=%d exists=%v", n, exists(d))
	}
	syscall.CloseHandle(h)

	// 子目录本身被打开 (比如目录监视) 也算占用。
	hd := openShared(t, filepath.Join(d, "Default"), syscall.FILE_FLAG_BACKUP_SEMANTICS)
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("子目录被打开着, 不能清: removed=%d exists=%v", n, exists(d))
	}
	syscall.CloseHandle(hd)

	if n := sweepProfilesIn(tmp, time.Now); n != 1 || exists(d) {
		t.Errorf("句柄都关了之后应当能清: removed=%d exists=%v", n, exists(d))
	}
	_ = os.RemoveAll(tmp)
}
