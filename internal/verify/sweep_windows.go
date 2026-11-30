//go:build windows

package verify

import (
	"os"
	"time"
)

// claimForRemoval judges whether a temporary user directory is being used by nobody, and when
// nobody is using it "claims" it (by renaming it) and returns the new path.
//
// Windows has a reliable criterion: as long as any file in the directory is open in another process,
// the whole directory cannot be renamed (the browser's cache files and lockfile stay open the whole
// time it runs). A successful rename means nobody is holding it, and it completes the claim at the
// same time -- when two processes sweep the same directory at once, only one of the renames can
// succeed.
// A rename rather than "try to delete": deleting would wipe out half the cache of a running browser.
func claimForRemoval(path string, _ func() time.Time) (string, bool) {
	claimed := path + ".rscan-sweep"
	if err := os.Rename(path, claimed); err != nil {
		return "", false
	}
	return claimed, true
}
