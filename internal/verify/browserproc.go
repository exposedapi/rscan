package verify

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// waitProcessExit waits for a process to exit, for at most max. It returns whether it has
// already exited.
//
// A browser process takes a while to really disappear after its context has been cancelled;
// deleting its user directory while the process is still there does not work, because the files
// are held open (Windows). Polling is used rather than os.Process.Wait: the process object
// belongs to chromedp, which is already waiting on it itself, and waiting on it a second time
// is undefined behaviour.
func waitProcessExit(pid int, max time.Duration) bool {
	if pid <= 0 {
		return true
	}
	deadline := time.Now().Add(max)
	for {
		if !pidAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// removeDirRetry deletes a directory, and when it cannot be deleted (the files have only just
// been released, antivirus software is scanning them) it tries again a moment later.
// Not managing to delete it in the end is not reported as an error either: what is left behind
// is cleared up by the next SweepStaleProfiles.
func removeDirRetry(dir string) {
	if dir == "" {
		return
	}
	for i := 0; i < 6; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// dirSizeCap is how many entries are looked at at most when measuring the size of a directory.
// There are a great many files in a browser cache, and measuring the size must not turn into one
// long traversal; when it cannot be finished, the figure is taken from what has been seen so far,
// which can only come out too small (recycling later), never recycling by mistake.
const dirSizeCap = 60000

// dirSize estimates how many bytes a directory takes up (traversing at most dirSizeCap entries).
func dirSize(dir string) int64 {
	if dir == "" {
		return 0
	}
	var total int64
	seen := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		seen++
		if seen > dirSizeCap {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			if info, e := d.Info(); e == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}
