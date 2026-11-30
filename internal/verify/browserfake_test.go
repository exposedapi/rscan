package verify

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// TestMain has the test binary double as a "fake browser": when RSCAN_FAKE_BROWSER_OUT is set,
// it writes the command-line arguments it received into that file and exits. It is used to
// assert on the arguments actually passed to the browser, without starting a real Chrome.
func TestMain(m *testing.M) {
	if out := os.Getenv("RSCAN_FAKE_BROWSER_OUT"); out != "" {
		_ = os.WriteFile(out, []byte(strings.Join(os.Args[1:], "\n")), 0o644)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// The command line actually passed to the browser has to carry: our own user directory, the
// cache caps, and the batch of arguments that was already there; and when the browser will not
// start, the user directory we created must not be left behind.
func TestStartGenPassesTheCapsAndCleansUpWhenTheBrowserCannotStart(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	out := t.TempDir() + "/args.txt"
	t.Setenv("RSCAN_FAKE_BROWSER_OUT", out)

	cfg := config.Default()
	cfg.BrowserPath = self
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if _, err := startGen(ctx, cfg); err == nil {
		t.Fatal("the fake browser gives out no debugging address, so startup should fail")
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the fake browser was not started: %v", err)
	}
	args := string(b)
	for _, want := range []string{
		"--disk-cache-size=268435456", "--media-cache-size=67108864", "--user-data-dir=",
		"--headless", "--no-sandbox", "--ignore-certificate-errors", "--disable-sync",
		"--disable-background-networking", "--disable-extensions", "--mute-audio", "--hide-scrollbars",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("the arguments passed to the browser are missing %s:\n%s", want, args)
		}
	}

	// After a failed startup the user directory (the chromedp-runner prefix) must already have been deleted.
	for _, line := range strings.Split(args, "\n") {
		if dir, ok := strings.CutPrefix(line, "--user-data-dir="); ok {
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("the user directory is still there after a failed startup: %s", dir)
			}
			if !strings.Contains(dir, profilePrefix) {
				t.Errorf("the name of the user directory has to carry the %s prefix: %s", profilePrefix, dir)
			}
		}
	}
}
