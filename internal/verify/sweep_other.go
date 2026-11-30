//go:build !windows

package verify

import (
	"io/fs"
	"path/filepath"
	"time"
)

// idleBeforeClaim is the quiet period required on non-Windows systems to judge "nobody is using it":
// no file in the directory has been modified for that long. While the browser is alive its cache
// files are updated constantly.
const idleBeforeClaim = 60 * time.Minute

// claimForRemoval judges whether a temporary user directory is being used by nobody. These systems
// have no criterion like Windows' "a directory cannot be renamed while a file in it is open", so all
// that can be looked at is whether any file was modified recently: conservative, better to delete
// too few.
func claimForRemoval(path string, now func() time.Time) (string, bool) {
	newest := time.Time{}
	seen := 0
	truncated := false
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		seen++
		if seen > dirSizeCap {
			truncated = true
			return filepath.SkipAll
		}
		if info, e := d.Info(); e == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	// Without a complete walk the newest modification time is unknown, so to be conservative treat it as in use.
	if truncated || now().Sub(newest) < idleBeforeClaim {
		return "", false
	}
	return path, true
}
