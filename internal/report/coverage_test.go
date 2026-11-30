package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// An old summary with no coverage information must not grow a coverage field once serialised:
// neither the live-written history files nor the scripts consuming the JSON in CI should look any
// different because of this addition.
func TestSummaryWithoutCoverageOmitsField(t *testing.T) {
	b, err := json.Marshal(Summary{Requests: 3})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "coverage") {
		t.Errorf("with no coverage information the coverage field should not appear: %s", b)
	}
}

// A ledger where nothing was capped at all (every field zero) must still be written out, and as an
// empty object: the UI relies on "whether there is a coverage item" to tell "genuinely not
// truncated" from "an old record from before this feature".
func TestEmptyCoverageIsStillWritten(t *testing.T) {
	rep := Build(nil, time.Now(), nil, Summary{Coverage: &Coverage{}})
	b, err := json.Marshal(rep.Summary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"coverage":{}`) {
		t.Errorf("an all-zero coverage should be written as an empty object: %s", b)
	}
	if rep.Summary.Coverage.Any() {
		t.Error("an all-zero coverage should not report that a cap held it back")
	}
}

func TestCoverageAnyCoversEveryField(t *testing.T) {
	cases := map[string]Coverage{
		"pages":   {PagesCapped: 1},
		"depth":   {DepthCapped: 1},
		"host":    {HostPagesCapped: 1},
		"hosts":   {HostsDropped: 1},
		"passive": {PassiveDropped: 1},
		"script":  {ScriptsOverQuota: 1},
		"unread":  {ScriptsUnread: 1},
		"budget":  {BudgetExhausted: true},
	}
	for name, c := range cases {
		c := c
		if !c.Any() {
			t.Errorf("%s was capped, yet Any() says it was not", name)
		}
	}
	var nilCov *Coverage
	if nilCov.Any() {
		t.Error("nil should not report that a cap held it back")
	}
}

// The field names are a contract the UI (app.js) and the history files both depend on; renaming
// one silently breaks both sides.
func TestCoverageJSONFieldNames(t *testing.T) {
	c := Coverage{
		PagesCapped: 1, DepthCapped: 2, HostPagesCapped: 3,
		HostCaps:     []HostCap{{Host: "a.example.com", Dropped: 3}},
		HostsDropped: 4, PassiveDropped: 5, ScriptsOverQuota: 6, ScriptsUnread: 7,
		BudgetExhausted: true,
	}
	b, _ := json.Marshal(c)
	for _, want := range []string{
		`"pages_capped":1`, `"depth_capped":2`, `"host_pages_capped":3`,
		`"host_caps":[{"host":"a.example.com","dropped":3}]`, `"hosts_dropped":4`,
		`"passive_dropped":5`, `"scripts_over_quota":6`, `"scripts_unread":7`,
		`"budget_exhausted":true`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s: %s", want, b)
		}
	}
}

// The newly added truncations must make Any() true as well; while a deliberate fold count is not a
// truncation, so on its own it leaves Any() false.
func TestCoverageAnyForLateSeedsWellKnownAndFolds(t *testing.T) {
	for name, c := range map[string]Coverage{
		"late":      {LateSeedsCapped: 1},
		"wellknown": {WellKnownDropped: 1},
		"sitemaps":  {SitemapsUnread: 1},
	} {
		c := c
		if !c.Any() {
			t.Errorf("%s is a truncation, Any should be true", name)
		}
	}
	for name, c := range map[string]Coverage{
		"facet": {FacetSkipped: 3},
		"route": {RouteCollapsed: 3},
	} {
		c := c
		if c.Any() {
			t.Errorf("%s is a deliberate fold, it should not count as a truncation", name)
		}
	}
}
