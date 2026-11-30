package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// The per-host DOM query string probe being switched off is a real gap in coverage, so it must go
// into the truncation verdict and into the ledger.

func TestCoverageAnyCountsQueryProbeOff(t *testing.T) {
	if !(&Coverage{QueryProbeOffCount: 1, QueryProbeOffHosts: []string{"a.example.com"}}).Any() {
		t.Error("the query string probe was switched off for a host, yet Any() says it was not")
	}
	if !(&Coverage{QueryProbeOffCount: 300}).Any() {
		t.Error("only a total (the case where the list was truncated to something other than 0 hosts) should count too")
	}
	if (&Coverage{}).Any() {
		t.Error("an all-zero ledger should not count as hitting a ceiling")
	}
}

// The field names are a contract the UI and the history files depend on; with no host disabled
// neither field appears, so the CLI JSON is word for word what it was before this item existed.
func TestCoverageQueryProbeOffJSON(t *testing.T) {
	b, _ := json.Marshal(Coverage{QueryProbeOffHosts: []string{"a.example.com", "*"}, QueryProbeOffCount: 2})
	for _, want := range []string{`"query_probe_off_hosts":["a.example.com","*"]`, `"query_probe_off_count":2`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s: %s", want, b)
		}
	}
	b, _ = json.Marshal(Coverage{PagesCapped: 3})
	if strings.Contains(string(b), "query_probe") {
		t.Errorf("with no host disabled these two fields should not appear: %s", b)
	}
}
