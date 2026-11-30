package crawler

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

// Measure the link-expansion result against a real page. Skip if the file cannot be read, so
// this is not a hard CI dependency.
func TestExtractRealPage(t *testing.T) {
	path := os.Getenv("RSCAN_REAL_HTML")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skip("RSCAN_REAL_HTML not given, skipping")
	}
	base, _ := url.Parse(os.Getenv("RSCAN_REAL_BASE"))
	info := Extract(base, b)

	hosts := map[string]bool{}
	for _, l := range info.Links {
		if u, err := url.Parse(l); err == nil {
			hosts[u.Hostname()] = true
		}
	}
	t.Logf("extracted %d links, covering %d distinct hosts", len(info.Links), len(hosts))
	var names []string
	for h := range hosts {
		names = append(names, h)
	}
	if len(names) > 12 {
		names = names[:12]
	}
	t.Logf("host samples: %s", strings.Join(names, " "))
}
