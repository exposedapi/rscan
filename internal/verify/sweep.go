package verify

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Sweeping the browser's temporary user directories.
//
// Every time the headless browser starts it creates a chromedp-runner* directory under the system
// temporary directory (cache, code cache and so on), and deletes it on a normal exit. But when the
// scan process is forcibly ended (process killed, power cut, test timeout) nobody is left to delete
// it -- measured in practice, one person's disk had accumulated 126 of them, 11.7 GB in all, which
// left only 2 GB on the C drive.
// So before every service start and every browser start, the ones "nobody is using" are cleaned up
// in passing.
const (
	// profilePrefix is the name prefix chromedp gives its temporary user directories.
	profilePrefix = "chromedp-runner"
	// A directory created within sweepMinAge is always left alone: it may be a browser another scan has just started.
	sweepMinAge = 2 * time.Minute
	// sweepMaxDirs is how many directories at most are handled in one pass, sweepBudget how long one pass may take at most:
	// the sweep is something done in passing and must not slow the start down. The rest is cleaned next time.
	sweepMaxDirs = 400
	sweepBudget  = 15 * time.Second
)

// SweepStaleProfiles cleans up the chromedp-runner* directories under the system temporary directory
// that no browser is using, and returns how many were cleaned up. It deletes only the ones confirmed
// to be held by nobody: a directory held by a running browser (this process's own, or another
// rscan's) is always skipped.
func SweepStaleProfiles() int {
	return sweepProfilesIn(os.TempDir(), time.Now)
}

func sweepProfilesIn(tmp string, now func() time.Time) int {
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return 0
	}
	deadline := now().Add(sweepBudget)
	removed, handled := 0, 0
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), profilePrefix) {
			continue
		}
		if handled >= sweepMaxDirs || now().After(deadline) {
			break
		}
		path := filepath.Join(tmp, e.Name())
		info, err := e.Info()
		if err != nil || now().Sub(info.ModTime()) < sweepMinAge {
			continue
		}
		handled++
		claimed, ok := claimForRemoval(path, now)
		if !ok {
			continue // a browser is holding it, or it was modified just now
		}
		if err := os.RemoveAll(claimed); err == nil {
			removed++
		}
	}
	return removed
}
