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

// An old directory nobody is using is cleaned up; one with the wrong name, or one that is too new, is left alone.
func TestSweepRemovesStaleProfilesOnly(t *testing.T) {
	tmp := t.TempDir()
	stale := mkProfile(t, tmp, "chromedp-runner111", 3*time.Hour)
	fresh := mkProfile(t, tmp, "chromedp-runner222", 10*time.Second)
	other := mkProfile(t, tmp, "someone-elses-dir", 3*time.Hour)
	leftover := mkProfile(t, tmp, "chromedp-runner333.rscan-sweep", 3*time.Hour)

	n := sweepProfilesIn(tmp, time.Now)
	if exists(stale) || exists(leftover) {
		t.Errorf("an old directory nobody is using should be cleaned up: stale=%v leftover=%v", exists(stale), exists(leftover))
	}
	if !exists(fresh) {
		t.Error("a directory just created may be a browser another scan has just started, it must not be touched")
	}
	if !exists(other) {
		t.Error("a directory whose name has no chromedp-runner prefix must not be touched")
	}
	if n != 2 {
		t.Errorf("2 should have been cleaned up, got %d", n)
	}
}

// When a process is holding a file in the directory (the way it looks while the browser runs), it must never be deleted.
func TestSweepNeverTouchesADirInUse(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the occupancy criterion exists only on Windows; other systems judge by the most recent modification time, see TestSweepKeepsRecentlyModifiedProfilesOnUnix")
	}
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner444", 3*time.Hour)
	f, err := os.Open(filepath.Join(d, "Default", "Cache", "data_0")) // like Chrome's cache files, delete permission is not shared
	if err != nil {
		t.Fatal(err)
	}

	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Fatalf("a file in the directory is open, it must not be cleaned: removed=%d exists=%v", n, exists(d))
	}
	// Once it is closed it can be cleaned.
	f.Close()
	if n := sweepProfilesIn(tmp, time.Now); n != 1 || exists(d) {
		t.Errorf("once the file is released it should be cleanable: removed=%d exists=%v", n, exists(d))
	}
}

// Non-Windows: a file in the directory having been modified recently counts as in use.
func TestSweepKeepsRecentlyModifiedProfilesOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses the occupancy criterion")
	}
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner555", 3*time.Hour)
	now := time.Now()
	_ = os.Chtimes(filepath.Join(d, "Default", "Cache", "data_0"), now, now) // the cache file was written just now
	_ = os.Chtimes(d, now.Add(-3*time.Hour), now.Add(-3*time.Hour))
	if n := sweepProfilesIn(tmp, time.Now); n != 0 || !exists(d) {
		t.Errorf("a file inside was modified just now, it must not be cleaned: removed=%d", n)
	}
}

// One sweep has a cap on the count, so it does not drag on without limit.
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
		t.Errorf("at most %d are handled in one pass, got %d cleaned", sweepMaxDirs, n)
	}
	left, _ := os.ReadDir(tmp)
	if len(left) == 0 {
		t.Error("what is beyond the cap should be left for the next time")
	}
}

// Measuring the directory size: summed recursively, a non-existent directory counts as 0.
func TestDirSize(t *testing.T) {
	tmp := t.TempDir()
	d := mkProfile(t, tmp, "chromedp-runner666", 0)
	if got := dirSize(d); got != int64(len("cache")) {
		t.Errorf("dirSize = %d, want %d", got, len("cache"))
	}
	if dirSize(filepath.Join(tmp, "nope")) != 0 || dirSize("") != 0 {
		t.Error("a non-existent directory should measure 0")
	}
}

// Directory deletion retry: a held file in the directory means it cannot be deleted at first, and can be once it is released.
func TestRemoveDirRetryEventuallyRemoves(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a held file not being deletable is Windows behaviour")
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
		t.Error("once the file is released the retry should manage to delete it")
	}
}

func TestWaitProcessExit(t *testing.T) {
	if !waitProcessExit(0, time.Second) {
		t.Error("process id 0 (no process) should return exited immediately")
	}
	if pidAlive(os.Getpid()) != true {
		t.Error("this process is of course alive")
	}
	if waitProcessExit(os.Getpid(), 120*time.Millisecond) {
		t.Error("this process is still alive, there is no waiting for it to exit")
	}
}
