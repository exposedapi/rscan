package web

import (
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The default values in the web form are hard-coded in app.js, which makes them a second copy of
// the defaults on the Go side.
//
// Two copies drift, and the way drift shows up is especially hard to track down: the same target
// scans one way from the command line and another way from the web UI, which looks like an
// unstable scanner when in fact only the two sides' gates are opened to different widths.
// This test pins the two copies together, so changing one and forgetting the other is reported on
// the spot.
func TestWebUIDefaultsMatchGoDefaults(t *testing.T) {
	b, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatalf("reading ui/app.js failed: %v", err)
	}
	src := string(b)

	cfg := config.Default()
	want := map[string]int{
		"depth":       cfg.MaxDepth,
		"maxPages":    cfg.MaxPages,
		"maxRequests": cfg.MaxRequests,
		"concurrency": cfg.Concurrency,
		// The default for Pages per host lives in the web package (wildcard-only), not in
		// config.Default.
		"pagesPerHost": DefaultPagesPerHost,
	}

	for key, exp := range want {
		re := regexp.MustCompile(key + `\s*:\s*(\d+)`)
		m := re.FindStringSubmatch(src)
		if m == nil {
			t.Errorf("cannot find %s in the DEFAULTS in app.js", key)
			continue
		}
		got, err := strconv.Atoi(m[1])
		if err != nil {
			t.Errorf("%s has the value %q, which is not a number", key, m[1])
			continue
		}
		if got != exp {
			t.Errorf("%s: the web default is %d, the Go default is %d -- the two do not match", key, got, exp)
		}
	}
}
