package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// Both the deep-mining quota hitting its ceiling and the list of hosts dropped by the host-count
// cap must be readable back out of the ledger.

func TestCoverageAnyCountsDeepOverQuota(t *testing.T) {
	c := Coverage{DeepOverQuota: 1}
	if !c.Any() {
		t.Error("the deep-mining quota hit its ceiling, yet Any() says it did not")
	}
	// A list with no count does not count as hitting the ceiling: the list is the detail behind
	// the count, it does not stand on its own
	if (&Coverage{HostsDroppedNames: []string{"a.example.com"}}).Any() {
		t.Error("the list is the detail behind HostsDropped, a list on its own should not count as hitting the ceiling")
	}
}

// The field names are a contract the UI and the history files depend on.
func TestCoverageDeepJSONFieldNames(t *testing.T) {
	c := Coverage{
		HostsDropped: 2, HostsDroppedNames: []string{"a.example.com", "b.example.com"},
		DeepOverQuota: 9,
	}
	b, _ := json.Marshal(c)
	for _, want := range []string{
		`"hosts_dropped":2`,
		`"hosts_dropped_names":["a.example.com","b.example.com"]`,
		`"deep_over_quota":9`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s: %s", want, b)
		}
	}
}

// With no ceiling hit these two fields do not appear: neither the live-written history files nor
// the scripts consuming the JSON in CI should look any different because of this addition.
func TestCoverageDeepFieldsOmittedWhenZero(t *testing.T) {
	b, _ := json.Marshal(Coverage{PagesCapped: 1})
	for _, bad := range []string{"deep_over_quota", "hosts_dropped_names"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("when zero %s should not appear: %s", bad, b)
		}
	}
}
