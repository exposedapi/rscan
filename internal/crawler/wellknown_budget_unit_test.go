package crawler

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

// The arithmetic of the request budget share and the plan for the read scale. The behaviour tests
// that go through seedWellKnown are in wellknown_budget_test.go.

func TestDiscoveredBudgetShare(t *testing.T) {
	for _, tc := range []struct {
		name      string
		max       int
		remaining int64
		want      int
	}{
		// default budget: share 1200, fits 100 hosts x 5 requests (500), behaviour unchanged
		{"default budget", config.DefaultMaxRequests, config.DefaultMaxRequests - 20, 1200},
		// the small budgets proved in review: budget 50 / 100 / 150 / 200 / 250
		{"budget 50", 50, 47, 1},
		{"budget 100", 100, 97, 2},
		{"budget 150", 150, 147, 3},
		{"budget 200", 200, 197, 4},
		{"budget 250", 250, 247, 5},
		// the second cap: a twentieth of the remaining budget
		{"remaining budget smaller", 3000, 1000, 50},
		{"remaining budget big enough", 3000, 2900, 60},
		{"budget exhausted", 3000, 0, 0},
		{"negative remainder still gives no negative number", 3000, -5, 0},
		// no budget limit: no share is set
		{"no budget limit", 0, 1 << 30, discoveredUnlimited},
		{"a negative budget is also no limit", -1, 1 << 30, discoveredUnlimited},
	} {
		if got := discoveredBudgetShare(tc.max, tc.remaining); got != tc.want {
			t.Errorf("%s: discoveredBudgetShare(%d, %d) = %d, want %d", tc.name, tc.max, tc.remaining, got, tc.want)
		}
	}
	// pinned as literals: changing these two numbers means changing the budget allocation, so change
	// them deliberately
	if discoveredSharePercent != 2 || discoveredRemainingDiv != 20 || discoveredMinHostCost != 3 {
		t.Errorf("the share parameters changed: percentage %d, remainder divisor %d, minimum per host %d", discoveredSharePercent, discoveredRemainingDiv, discoveredMinHostCost)
	}
}

func TestDiscoveredPlan(t *testing.T) {
	full := 1 + hostLimits.maxFiles // the default cap per host: 5 requests
	if full != 5 {
		t.Fatalf("control precondition: at most 5 requests per host by default, got %d", full)
	}

	// the share fits: the default cap is returned as it is and not one host is lost
	for _, tc := range []struct{ hosts, share int }{
		{40, 40 * 5}, {40, 1200}, {100, 1200}, {1, 5}, {7, discoveredUnlimited},
	} {
		n, lim := discoveredPlan(tc.hosts, tc.share)
		if n != tc.hosts || !reflect.DeepEqual(lim, hostLimits) {
			t.Errorf("hosts=%d share=%d: should return (%d, the default cap) as it is, got (%d, %+v)", tc.hosts, tc.share, tc.hosts, n, lim)
		}
	}

	// does not fit: first shrink the per-host cap (no host is lost), then read fewer hosts
	for _, tc := range []struct {
		hosts, share int
		wantN        int
		wantFiles    int
	}{
		{40, 199, 40, 3},   // 4 each: robots + 3 sitemaps
		{40, 120, 40, 2},   // 3 each: robots + 2 sitemaps, fits exactly
		{40, 119, 39, 2},   // 3 each does not fit 40: read one fewer
		{40, 60, 20, 2},    // at least 3 each: read 20
		{40, 5, 1, 2},      // one host, 3 requests
		{40, 2, 0, 2},      // not even enough for one host's minimum share: read nothing
		{40, 0, 0, 2},      // no share
		{1, 4, 1, 3},       // a single host with share 4: robots + 3 sitemaps
		{1, 3, 1, 2},       // a single host with share 3
		{3, 8, 2, 2},       // 3 hosts with 8: 2 each < 3, so count the minimum of 3 and read 2
		{100, 499, 100, 3}, // 100 hosts at 4 each
	} {
		n, lim := discoveredPlan(tc.hosts, tc.share)
		if n != tc.wantN || lim.maxFiles != tc.wantFiles {
			t.Errorf("hosts=%d share=%d: want %d read and at most %d sitemaps each, got %d and %d", tc.hosts, tc.share, tc.wantN, tc.wantFiles, n, lim.maxFiles)
		}
		if lim.declared > lim.maxFiles {
			t.Errorf("hosts=%d share=%d: the declared sitemap count %d must not exceed the read cap %d (a failed read does not count as read and would break through the cap)", tc.hosts, tc.share, lim.declared, lim.maxFiles)
		}
	}

	// property: hosts read x max requests per host never exceeds the share, and the host count never
	// exceeds the total and never decreases as the share grows
	prev := map[int]int{}
	for hosts := 1; hosts <= 100; hosts++ {
		for share := 0; share <= 700; share++ {
			n, lim := discoveredPlan(hosts, share)
			if n < 0 || n > hosts {
				t.Fatalf("hosts=%d share=%d: host count %d out of range", hosts, share, n)
			}
			if n*(1+lim.maxFiles) > share {
				t.Fatalf("hosts=%d share=%d: %d hosts read x at most %d requests each = %d, over the share", hosts, share, n, 1+lim.maxFiles, n*(1+lim.maxFiles))
			}
			if lim.maxFiles < 2 || lim.maxFiles > hostLimits.maxFiles || lim.declared > lim.maxFiles {
				t.Fatalf("hosts=%d share=%d: the per-host cap is unreasonable %+v", hosts, share, lim)
			}
			if n < prev[hosts] {
				t.Fatalf("hosts=%d share=%d: the share grew yet fewer hosts are read (%d -> %d)", hosts, share, prev[hosts], n)
			}
			prev[hosts] = n
		}
	}
}

// The number of hosts the share could not read must be recorded faithfully on the ledger: some
// were never planned to be read, and some were not opened for reading after retries amplified the
// spend past the share.
func TestDiscoveredBudgetSkipIsCountedInStats(t *testing.T) {
	apex := wktHostSite(t, nil, nil)
	var hosts []*wktSite
	for i := 0; i < 40; i++ {
		hosts = append(hosts, newWktSite(t, func(w http.ResponseWriter, r *http.Request, o string) {
			if r.URL.Path == "/robots.txt" {
				fmt.Fprint(w, "Disallow: /d/\n")
				return
			}
			http.NotFound(w, r)
		}))
	}
	c := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 3000 // share 60: at least 3 each, read 20
	})
	var logs []string
	c.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	wktSeeds(t, c)

	st := c.WellKnownStats()
	// the total adopted entries are still capped by the budget: 3000/200 = 15
	if st.Hosts != 20 || st.HostBudgetSkipped != 20 || st.HostSeeds != 15 {
		t.Errorf("of 40 hosts the first 20 are read and the other 20 recorded as not read for budget, got %+v", st)
	}
	joined := fmt.Sprint(logs)
	if !containsAll(joined, "share is only 60 requests", "only the first 20", "other 20 are not read") {
		t.Errorf("the reason and the count of what was skipped should be stated in the log:\n%v", logs)
	}

	// the share cannot read even one host: the whole step is skipped, and that must still be recorded
	// on the ledger and the reason stated
	c2 := wktCrawler(t, wktRoots(apex), wktRoots(hosts...), func(cfg *config.Config, _ *Crawler) {
		cfg.MaxRequests = 100
	})
	logs = nil
	c2.Log = func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }
	if seeds := wktSeeds(t, c2); len(seeds) != 0 {
		t.Errorf("when the share is not enough there should not be a single entry, got %v", seeds)
	}
	if st := c2.WellKnownStats(); st.Hosts != 0 || st.HostBudgetSkipped != 40 {
		t.Errorf("when the whole step is skipped 40 hosts should be recorded as not read for budget, got %+v", st)
	}
	if !containsAll(fmt.Sprint(logs), "share is only 2 requests", "other 40 are not read") {
		t.Errorf("the reason for skipping the whole step should be stated in the log:\n%v", logs)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
