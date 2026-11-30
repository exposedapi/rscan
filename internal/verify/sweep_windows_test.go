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

// Chrome's cache files are opened in a way that "lets others delete them" (FILE_SHARE_DELETE). The
// occupancy criterion must hold for this way of opening too -- otherwise the sweep would rename away
// the directory of a running browser.
func TestSweepNeverTouchesADirWithShareDeleteHandles(t *testing.T) {
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner888", 3*time.Hour)
	file := filepath.Join(d, "Default", "Cache", "data_0")

	h := openShared(t, file, syscall.FILE_ATTRIBUTE_NORMAL)
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("a file in the directory is open in SHARE_DELETE mode, it must not be cleaned: removed=%d exists=%v", n, exists(d))
	}
	syscall.CloseHandle(h)

	// A subdirectory itself being open (directory watching, say) counts as occupancy too.
	hd := openShared(t, filepath.Join(d, "Default"), syscall.FILE_FLAG_BACKUP_SEMANTICS)
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("a subdirectory is open, it must not be cleaned: removed=%d exists=%v", n, exists(d))
	}
	syscall.CloseHandle(hd)

	if n := sweepProfilesIn(tmp, time.Now); n != 1 || exists(d) {
		t.Errorf("once all handles are closed it should be cleanable: removed=%d exists=%v", n, exists(d))
	}
	_ = os.RemoveAll(tmp)
}
