package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Reaching the deep-mining quota must be said out loud, and it must reach the coverage record.
//
// The original 30 deep-mining slots said nothing at all when they were used up -- neither in the
// closing summary nor in the JSON coverage, so the user only saw "no vulnerabilities found" and had
// no idea a batch of lazy chunks and source maps had gone unread.

// deepChunkSite starts a single-page application: the entry script (which declares a source map)
// refers to nChunks chunks as literals.
func deepChunkSite(t *testing.T, nChunks int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><script src="/static/app.js"></script></body></html>`)
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		var b strings.Builder
		for i := 0; i < nChunks; i++ {
			fmt.Fprintf(&b, `import("./chunk-%02d.js");`, i)
		}
		b.WriteString("\n//# sourceMappingURL=app.js.map")
		fmt.Fprint(w, b.String())
	})
	mux.HandleFunc("/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".map") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"version":3,"sources":["a.js"],"sourcesContent":["var q='/x/y?z=1';"]}`)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `var r=1;`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestDeepOverQuotaReachesCoverageAndSummary(t *testing.T) {
	srv := deepChunkSite(t, 38) // 39 demands including the source map, per-host share 30
	cfg, cw, cli := crawled(t, srv, 500, 0)

	cov := collectCoverage(cfg, cw, cli, 0, nil)
	if cov == nil || cov.DeepOverQuota != 9 || !cov.Any() {
		t.Fatalf("the 9 that exceeded the deep-mining quota did not reach the coverage record: %+v", cov)
	}

	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	out := sink.joined()
	for _, want := range []string{"deep-mining quota", "9 more lazy chunks", "upper bound", "--max-requests"} {
		if !strings.Contains(out, want) {
			t.Errorf("the closing summary is missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "truncated by a cap") {
		t.Errorf("deep-mining reached a quota, so the heading should be truncated by a cap:\n%s", out)
	}
}

// control case: when the slots are enough the coverage record is still nil (the JSON report is word
// for word identical) and the closing summary does not say a single word.
func TestDeepQuotaSilentWhenNotExhausted(t *testing.T) {
	srv := deepChunkSite(t, 10)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil {
		t.Errorf("should return nil when no cap was reached: %+v", cov)
	}
	sink := &memSink{}
	reportCaps(cfg, cw, 0, sink)
	if sink.count() != 0 {
		t.Errorf("no cap at all was reached, yet it spoke:\n%s", sink.joined())
	}
}

// The list of dropped hosts reaches the coverage record: the count passed in is the authority, and
// the list keeps at most 100 names.
func TestCollectCoverageKeepsDroppedHostNames(t *testing.T) {
	srv := farm(t, 3)
	cfg, cw, cli := crawled(t, srv, 500, 0)

	few := []string{"a.example.com", "b.example.com"}
	cov := collectCoverage(cfg, cw, cli, 2, few)
	if cov.HostsDropped != 2 || strings.Join(cov.HostsDroppedNames, ",") != "a.example.com,b.example.com" {
		t.Errorf("the list did not reach the record: %+v", cov)
	}

	var many []string
	for i := 0; i < 250; i++ {
		many = append(many, fmt.Sprintf("h%03d.example.com", i))
	}
	cov = collectCoverage(cfg, cw, cli, len(many), many)
	if cov.HostsDropped != 250 {
		t.Errorf("the total must be the real 250, got %d", cov.HostsDropped)
	}
	if len(cov.HostsDroppedNames) != maxHostsDroppedKept ||
		cov.HostsDroppedNames[0] != "h000.example.com" || cov.HostsDroppedNames[99] != "h099.example.com" {
		t.Errorf("the list should keep the first %d: got %d", maxHostsDroppedKept, len(cov.HostsDroppedNames))
	}

	// The list in the record is a copy: changing it must not touch the caller's slice
	cov.HostsDroppedNames[0] = "changed"
	if many[0] != "h000.example.com" {
		t.Error("the record's list and the caller's slice share memory")
	}
	// When no host was dropped the list is empty (the field does not appear in the JSON)
	if cov := collectCoverage(cfg, cw, cli, 0, nil); cov != nil && cov.HostsDroppedNames != nil {
		t.Errorf("there should be no list when no host was dropped: %+v", cov)
	}
}
