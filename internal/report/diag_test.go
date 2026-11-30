package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The entry-page verdict: a path-segment injection point does not count as "surface actually
// tested". Under the default configuration every page fetched registers one path-segment injection
// point, so going by "zero injection points" alone, a scan whose entry was redirected away would
// never reach the warning branch and the closing line would be "No XSS vulnerabilities found".
func TestEntryOnlyScanIsNotTrustworthyEvenWithPathPoints(t *testing.T) {
	r := Build([]string{"https://t.example/"}, time.Now(), nil, Summary{Requests: 5, Pages: 1, Endpoints: 0, InjectionPoints: 1})
	if r.Trustworthy() {
		t.Error("a scan that only fetched the entry page and has no endpoint with parameters is not trustworthy")
	}
	w := r.Warning()
	if w == "" || !strings.Contains(w, "only the entry page was fetched") {
		t.Errorf("it should give the entry-page hint, got %q", w)
	}
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "No XSS vulnerabilities found") || !strings.Contains(buf.String(), "no usable result") {
		t.Errorf("the conclusion of the text report is wrong:\n%s", buf.String())
	}
}

// control: the trustworthiness verdict and the warning for these shapes are exactly as they were
// before the change.
func TestTrustworthyUnchangedForOtherShapes(t *testing.T) {
	for name, c := range map[string]struct {
		s       Summary
		trusted bool
	}{
		"single page but has endpoints with parameters": {Summary{Pages: 1, Endpoints: 2, InjectionPoints: 4}, true},
		"many pages, clean":                             {Summary{Pages: 20, Endpoints: 15, InjectionPoints: 40}, true},
		"two pages, no endpoint but injection points":   {Summary{Pages: 2, Endpoints: 0, InjectionPoints: 2}, true},
		"zero pages":                     {Summary{Pages: 0}, false},
		"blocked":                        {Summary{Pages: 10, Endpoints: 3, InjectionPoints: 9, Blocked: 1}, false},
		"many pages, no injection point": {Summary{Pages: 18, InjectionPoints: 0}, false},
	} {
		r := Build(nil, time.Now(), nil, c.s)
		if r.Trustworthy() != c.trusted {
			t.Errorf("%s: Trustworthy = %v, want %v", name, r.Trustworthy(), c.trusted)
		}
		if c.trusted && r.Warning() != "" {
			t.Errorf("%s: there should be no warning when it is trustworthy: %q", name, r.Warning())
		}
	}
}

// The entry 302s to an off-site host: the warning names that host, the status code and what to do
// next.
func TestWarningNamesOffsiteRedirect(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://www.t.example/", Status: 302, Redirect: "idp.example.net"}},
	}}
	w := Build(nil, time.Now(), nil, s).Warning()
	for _, want := range []string{"entry 302 -> idp.example.net (out of scope)", "the scan did not enter the site", `--scope "idp.example.net"`, "--cookie", "https://www.t.example/"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning is missing %q:\n%s", want, w)
		}
	}
	// control: with no ledger it is still the same old passage about an "API-only host", not a
	// word changed.
	plain := Build(nil, time.Now(), nil, Summary{Pages: 1, InjectionPoints: 1}).Warning()
	if !strings.Contains(plain, "the classic shape of an API-only host") || strings.Contains(plain, "idp.example.net") {
		t.Errorf("with no ledger it should be the original passage: %q", plain)
	}
}

func TestWarningNamesEntryErrorStatus(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Diagnostics: &Diagnostics{
		Entry: []EntryOutcome{{URL: "https://t.example/", Status: 404}},
	}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if !strings.Contains(w, "the entry returned HTTP 404") {
		t.Errorf("the warning should say the entry returned 404: %q", w)
	}
	s.Diagnostics.Entry[0] = EntryOutcome{URL: "https://t.example/", Status: 301}
	if w := Build(nil, time.Now(), nil, s).Warning(); !strings.Contains(w, "the entry returned a 301 redirect") {
		t.Errorf("an entry whose in-site redirect was not followed should be said separately: %q", w)
	}
}

// Truncated by the page / depth cap at the entry page: do not say "a larger depth will not help",
// that is the opposite of the truth.
func TestEntryOnlyWithCapDoesNotClaimDepthIsUseless(t *testing.T) {
	s := Summary{Pages: 1, InjectionPoints: 1, Coverage: &Coverage{DepthCapped: 12}}
	w := Build(nil, time.Now(), nil, s).Warning()
	if strings.Contains(w, "a larger depth will not help") || !strings.Contains(w, "truncated by a cap") {
		t.Errorf("when truncated by the depth cap it should suggest raising the cap: %q", w)
	}
}

// 0 pages: the warning names the dominant failure cause and what to do next.
func TestZeroPageWarningNamesDominantFailureClass(t *testing.T) {
	d := &Diagnostics{Fetch: &FetchHealth{Attempts: 9, Failures: 9, Errors: []ErrorClass{
		{Class: ErrClassRefused, Count: 7, Example: `Get "http://127.0.0.1:1/": dial tcp 127.0.0.1:1: connectex: refused`},
		{Class: ErrClassTimeout, Count: 2},
	}}}
	w := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d}).Warning()
	for _, want := range []string{"not a single page was fetched", "main cause: connection refused (refused), 7 times", "connectex", "protocol"} {
		if !strings.Contains(w, want) {
			t.Errorf("the 0-page warning is missing %q:\n%s", want, w)
		}
	}
	// The entry itself was blocked at the door
	d2 := &Diagnostics{Entry: []EntryOutcome{{URL: "http://t.example/logout", Class: ErrClassSkippedDangerous}}}
	w2 := Build(nil, time.Now(), nil, Summary{Pages: 0, Diagnostics: d2}).Warning()
	if !strings.Contains(w2, "destructive-action keyword") || !strings.Contains(w2, "no request was sent") {
		t.Errorf("when the entry is stopped by a destructive keyword it should say so plainly: %q", w2)
	}
	// control: the 0-page warning with no ledger has not a word changed.
	if got := Build(nil, time.Now(), nil, Summary{Pages: 0}).Warning(); got != "the scan could not proceed: not a single page was fetched. Check that the target is reachable and that the scope is configured correctly." {
		t.Errorf("the 0-page warning with no ledger has changed: %q", got)
	}
}

// JSON: with no ledger there is no diagnostics item (the CLI JSON is word for word the same); with
// a ledger the field names are stable; and the ledger does not enter Coverage.Any() -- a script
// reading the JSON treats coverage as the truncation flag.
func TestDiagnosticsJSONContract(t *testing.T) {
	plain, _ := json.Marshal(Build([]string{"x"}, time.Now(), nil, Summary{Pages: 20, Endpoints: 9}).Summary)
	if strings.Contains(string(plain), "diagnostics") {
		t.Errorf("with no ledger this item should not be there: %s", plain)
	}

	d := &Diagnostics{
		Entry: []EntryOutcome{{URL: "u", Status: 302, FinalURL: "f", Redirect: "h", Class: ErrClassDNS, Error: "e", Blocked: true}},
		Fetch: &FetchHealth{Attempts: 3, Failures: 1, Errors: []ErrorClass{{Class: "dns", Count: 1, Example: "x"}}, Status: []StatusCount{{Bucket: "404", Count: 2}}},
		Crawl: &CrawlLedger{SigFolded: 5, SigFamilies: 1, TopFolds: []FoldFamily{{Shape: "s", Count: 5, Example: "e"}}, FoldOverflow: 1,
			FacetSkipped: 2, RouteCollapsed: 3, OutOfScope: 4, TopHosts: []HostCount{{Host: "h", Count: 4}}, SiblingHosts: []HostCount{{Host: "s", Count: 1}},
			HostsOverflow: 1, Excluded: 1, NonHTTP: 1, Dangerous: 2, DangerSamples: []DangerousSample{{URL: "u", Keyword: "exit"}},
			PageCapped: 1, DepthCapped: 2, HostCapped: 3, LateCapped: 4, LeftoverAtStop: 9, LeftoverSeeds: 1},
		Render: &RenderLedger{Rendered: 1, Failed: 1, Timeouts: 1, DialogStalls: 1, RequestCapHits: 1, LinkCapHits: 1, FallbackParses: 1,
			FallbackTruncated: 1, DroppedForms: 1, BrowserRequests: 1, RuntimeLeadsNonGet: 1, RuntimeLeadNames: []NameCount{{Name: "n", Count: 1}},
			StubRenders: 1, StubSkipped: 1},
	}
	b, err := json.Marshal(Summary{Diagnostics: d})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`"diagnostics"`, `"entry"`, `"redirect_host"`, `"error_class"`, `"final_url"`, `"fetch"`, `"attempts"`, `"failures"`, `"errors"`, `"status"`, `"bucket"`,
		`"crawl"`, `"sig_folded"`, `"sig_families"`, `"top_folds"`, `"shape"`, `"fold_overflow"`, `"facet_skipped"`, `"route_collapsed"`,
		`"out_of_scope"`, `"top_hosts"`, `"sibling_hosts"`, `"hosts_overflow"`, `"excluded"`, `"non_http"`, `"dangerous"`, `"danger_samples"`, `"keyword"`,
		`"page_capped"`, `"depth_capped"`, `"host_capped"`, `"late_capped"`, `"leftover_at_stop"`, `"leftover_seeds"`,
		`"render"`, `"pages_rendered"`, `"render_failed"`, `"render_timeouts"`, `"dialog_stalls"`, `"request_cap_hits"`, `"link_cap_hits"`,
		`"fallback_parses"`, `"fallback_truncated"`, `"dropped_forms"`, `"browser_requests_seen"`, `"runtime_leads_nonget"`, `"runtime_lead_names"`,
		`"offsite_stub_renders"`, `"offsite_stub_skipped"`,
	} {
		if !strings.Contains(string(b), key) {
			t.Errorf("the JSON is missing %s", key)
		}
	}
	var back Summary
	if err := json.Unmarshal(b, &back); err != nil || back.Diagnostics == nil || back.Diagnostics.Crawl.SigFolded != 5 {
		t.Errorf("the round trip failed: %v %+v", err, back.Diagnostics)
	}

	// A ledger is not a truncation: it does not affect Coverage.Any(), and it does not make
	// coverage appear.
	if (&Coverage{}).Any() {
		t.Error("an empty coverage should not count as a truncation")
	}
	if Build(nil, time.Now(), nil, Summary{Diagnostics: d}).Summary.Coverage != nil {
		t.Error("carrying a ledger should not produce a coverage along the way")
	}
}

// An old record (with no diagnostics item) still loads as usual.
func TestOldSummaryWithoutDiagnosticsLoads(t *testing.T) {
	var s Summary
	old := `{"requests":10,"pages":2,"endpoints":1,"injection_points":1,"reflected_points":0,"protected_points":0,
	"payloads_sent":0,"browser_checks":0,"blocked_requests":0,"by_severity":{},"by_kind":{},"by_confidence":{},"coverage":{}}`
	if err := json.Unmarshal([]byte(old), &s); err != nil || s.Diagnostics != nil || s.Pages != 2 {
		t.Errorf("reading the old record failed: %v %+v", err, s)
	}
}
