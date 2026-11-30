package passive

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLivePerHost(t *testing.T) {
	if os.Getenv("RSCAN_LIVE") == "" {
		t.Skip("RSCAN_LIVE is not set")
	}
	hosts := strings.Split(os.Getenv("PROBE_HOSTS"), ",")
	needle := os.Getenv("PROBE_NEEDLE")
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Second)
	defer cancel()

	start := time.Now()
	res := FetchPerHost(ctx, c.Client(), hosts)
	urls, st := Summarize(res)
	t.Logf("took %s", time.Since(start).Round(time.Second))
	for _, r := range res {
		status := "complete"
		if r.Err != nil {
			status = "failed: " + r.Err.Error()
		} else if r.Pages > perHostFullPages {
			status = "too big, left to the domain-level sampling"
		}
		t.Logf("  %-30s %5d pages  %6d URLs  %s", r.Host, r.Pages, len(r.URLs), status)
	}
	t.Logf("summary: queried %d, complete %d, too big %d, failed %d, %d URLs in all",
		st.Queried, st.Complete, st.TooBig, st.Failed, st.URLs)
	if needle != "" {
		n := 0
		for _, u := range urls {
			if strings.Contains(u, needle) {
				if n < 3 {
					t.Logf("  match %s", u)
				}
				n++
			}
		}
		t.Logf("URLs containing %q: %d", needle, n)
	}
}
