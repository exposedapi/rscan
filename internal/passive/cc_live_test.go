package passive

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveCommonCrawl(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("RSCAN_LIVE is not set")
	}
	domain := os.Getenv("PROBE_DOMAIN")
	needle := os.Getenv("PROBE_NEEDLE")
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Second)
	defer cancel()

	if all, e := ccCollections(ctx, c.client); e == nil {
		t.Logf("batches picked: %v", spreadCollections(all, ccMaxCollections, ccYearGap))
	}
	start := time.Now()
	got, err := commonCrawl{}.Fetch(ctx, c.client, domain)
	t.Logf("took %s", time.Since(start).Round(time.Second))
	if err != nil {
		t.Fatalf("failed: %v", err)
	}
	t.Logf("got %d URLs", len(got))

	withQ, eps := 0, map[string]bool{}
	for _, u := range got {
		if strings.Contains(u, "?") {
			withQ++
		}
		if i := strings.IndexByte(u, '?'); i > 0 {
			eps[u[:i]] = true
		} else {
			eps[u] = true
		}
	}
	t.Logf("%d with parameters (%d%%), %d distinct endpoints", withQ, withQ*100/max1(len(got)), len(eps))

	if needle != "" {
		n := 0
		for _, u := range got {
			if strings.Contains(strings.ToLower(u), strings.ToLower(needle)) {
				if n < 3 {
					t.Logf("  match %s", u[:min1(len(u), 130)])
				}
				n++
			}
		}
		t.Logf("URLs containing %q: %d", needle, n)
	}
}

func max1(n int) int {
	if n < 1 {
		return 1
	}
	return n
}
func min1(a, b int) int {
	if a < b {
		return a
	}
	return b
}
