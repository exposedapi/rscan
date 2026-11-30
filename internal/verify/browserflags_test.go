package verify

import (
	"strconv"
	"testing"
)

// The browser caches must have a cap (over a long scan the cache only grows and never shrinks,
// and it will fill up whatever drive the temporary directory sits on); the cap must not be set
// below the common usage measured in practice, or it amounts to switching the cache off by the
// back door and making the target site take more requests.
func TestBrowserFlagsCapTheCachesAndOwnTheProfileDir(t *testing.T) {
	flags := extraBrowserFlags(`C:\tmp\chromedp-runnerX`)
	if flags["user-data-dir"] != `C:\tmp\chromedp-runnerX` {
		t.Errorf("the user directory has to be the one we created (we have to measure its size and clean it up ourselves): %v", flags["user-data-dir"])
	}
	disk, err := strconv.ParseInt(flags["disk-cache-size"].(string), 10, 64)
	if err != nil || disk < 200<<20 || disk > 1<<30 {
		t.Errorf("disk cache cap = %v, should be between 200 MB and 1 GB", flags["disk-cache-size"])
	}
	media, err := strconv.ParseInt(flags["media-cache-size"].(string), 10, 64)
	if err != nil || media <= 0 || media > 512<<20 {
		t.Errorf("media cache cap = %v", flags["media-cache-size"])
	}
}

// The prefix of the temporary directory must not change: the sweep (sweep.go) and the
// directories left behind historically both go by this prefix.
func TestProfilePrefixIsChromedpsOwn(t *testing.T) {
	if profilePrefix != "chromedp-runner" {
		t.Errorf("profilePrefix = %q", profilePrefix)
	}
}
