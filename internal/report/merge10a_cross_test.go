package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The merged cross tests (V10a): the per-host query string probe switch (RL2F) and the adjustable
// cap advice (RL3F) both added fields to Coverage, and both touched the tail of the Coverage struct
// and Any(). This proves that once they are together: each patch's trigger condition holds on its
// own and holds together as well; the JSON keys do not collide; the round trip is lossless; and by
// default (all zero) not a single extra key appears.

// mergedHostile is the malicious hostname that will appear in the list.
const mergedHostile = "<img src=x onerror=alert(1)>.example.com"

// fullMergedCoverage fills in every field of both patches.
func fullMergedCoverage() Coverage {
	return Coverage{
		// The pre-existing truncations (base)
		PagesCapped: 5, DeepOverQuota: 40, WellKnownDropped: 200,
		HostsDropped: 2, HostsDroppedNames: []string{mergedHostile, "b.example.com"},
		HostCaps: []HostCap{{Host: mergedHostile, Dropped: 9}},
		// RL2F
		QueryProbeOffHosts: []string{mergedHostile, "noisy.example.com", "*"}, QueryProbeOffCount: 3,
		// RL3F
		CapAdvice: &CapAdvice{
			Deep:        &DeepAdvice{Limit: 60, HostShare: 30, OverGlobal: 5, OverHost: 11, NeedGlobal: 71, NeedHost: 41, MaxEffectiveGlobal: 6000},
			Sitemap:     &SitemapAdvice{Cap: 500, Need: 700, MaxEffective: 2500, BoundBy: "max_pages"},
			HostEntries: &HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 7, TotalDropped: 150, NeedPerHost: 40, NeedTotal: 450, MaxEffectivePerHost: 50, MaxEffectiveTotal: 1200},
		},
	}
}

// Each patch's trigger condition holds on its own; they hold together; and RL3F's breakdown stays
// out of Any() by its own convention (Any() is only true once the count it hangs off is there).
func TestMergedCoverageAnyEachAloneAndTogether(t *testing.T) {
	adv := &CapAdvice{Deep: &DeepAdvice{Limit: 60, HostShare: 30, OverGlobal: 5, NeedGlobal: 71}}
	cases := []struct {
		name string
		c    *Coverage
		want bool
	}{
		{"nil", nil, false},
		{"empty", &Coverage{}, false},
		{"RL2 total", &Coverage{QueryProbeOffCount: 1}, true},
		{"RL2 list only", &Coverage{QueryProbeOffHosts: []string{"a.example.com"}}, true},
		{"RL3 breakdown only (does not trigger, by convention)", &Coverage{CapAdvice: adv}, false},
		{"RL3 breakdown + deep-mining quota held back", &Coverage{CapAdvice: adv, DeepOverQuota: 3}, true},
		{"RL3 breakdown + robots/sitemap held back", &Coverage{CapAdvice: &CapAdvice{Sitemap: &SitemapAdvice{Cap: 500, Need: 700}}, WellKnownDropped: 200}, true},
		{"RL2+RL3 breakdown without a count", &Coverage{QueryProbeOffCount: 2, CapAdvice: adv}, true},
		{"RL2+RL3 both there", &Coverage{QueryProbeOffCount: 2, CapAdvice: adv, DeepOverQuota: 3}, true},
		{"all there", func() *Coverage { c := fullMergedCoverage(); return &c }(), true},
	}
	for _, tc := range cases {
		if got := tc.c.Any(); got != tc.want {
			t.Errorf("%s: Any() = %v, want %v", tc.name, got, tc.want)
		}
	}
	// Relying on nothing but the other side's trigger item is true too (merging has not let one
	// item cover the other up).
	onlyQP := Coverage{QueryProbeOffCount: 2, QueryProbeOffHosts: []string{"a"}, CapAdvice: adv}
	onlyCap := Coverage{DeepOverQuota: 3, CapAdvice: adv}
	if !onlyQP.Any() || !onlyCap.Any() {
		t.Errorf("each patch's trigger item should make Any() true on its own: qp=%v cap=%v", onlyQP.Any(), onlyCap.Any())
	}
}

// JSON: every key of both patches appears, they do not collide with each other (top-level keys
// unique, struct tags unique), and the round trip is lossless.
func TestMergedCoverageJSONKeysDoNotCollide(t *testing.T) {
	in := fullMergedCoverage()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, _ := dec.Token(); tok != json.Delim('{') {
		t.Fatalf("not an object: %s", b)
	}
	seen := map[string]int{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		seen[k.(string)]++
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("top-level key %q appeared %d times", k, n)
		}
	}
	for _, want := range []string{
		"query_probe_off_hosts", "query_probe_off_count", // RL2F
		"cap_advice", // RL3F
		"pages_capped", "deep_over_quota", "well_known_dropped", "hosts_dropped_names", "host_caps",
	} {
		if seen[want] != 1 {
			t.Errorf("the JSON is missing the top-level key %q: %s", want, b)
		}
	}
	for _, want := range []string{`"cap_advice":{"deep":{`, `"sitemap":{"cap":500,"need":700`, `"host_entries":{"per_host":15,"total":300`,
		`"query_probe_off_hosts":["`, `"query_probe_off_count":3`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the JSON is missing %s", want)
		}
	}
	tags := map[string]string{}
	typ := reflect.TypeOf(Coverage{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			t.Errorf("field %s has no json key", f.Name)
			continue
		}
		if prev, dup := tags[name]; dup {
			t.Errorf("the json key %q is used by %s and %s at once", name, prev, f.Name)
		}
		tags[name] = f.Name
	}
	var out Coverage
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("the round trip does not match:\n%+v\n%+v", in, out)
	}
	rb, _ := json.Marshal(Summary{Pages: 3, Coverage: &in})
	if !strings.Contains(string(rb), `"coverage":{`) || !strings.Contains(string(rb), `"cap_advice"`) || !strings.Contains(string(rb), `"query_probe_off_count":3`) {
		t.Errorf("the Summary JSON is missing the contents of coverage: %s", rb)
	}
}

// Default: with neither patch triggered, the CLI JSON has not a single new key (word for word what
// it was before the merge).
func TestMergedCoverageDefaultsAddNoKeys(t *testing.T) {
	for _, c := range []Coverage{{}, {PagesCapped: 3}, {DeepOverQuota: 4, WellKnownDropped: 9}} {
		b, _ := json.Marshal(c)
		for _, k := range []string{"query_probe", "cap_advice"} {
			if strings.Contains(string(b), k) {
				t.Errorf("a zero value should not make %q appear: %s", k, b)
			}
		}
	}
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil, Summary{Requests: 3, Pages: 2, InjectionPoints: 4})
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "coverage") {
		t.Errorf("with no truncation the JSON should not carry coverage: %s", b)
	}
}

// Text / HTML / JSON files: with both patches' fields present at once the files can be written out,
// the malicious hostname does not turn into an executable tag, and the JSON round trip is lossless.
func TestMergedCoverageReportsTextHTMLJSONTogether(t *testing.T) {
	c := fullMergedCoverage()
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil,
		Summary{Requests: 5575, Pages: 1041, Endpoints: 80, InjectionPoints: 4233, Coverage: &c})
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "<img src=x") {
		t.Errorf("an unescaped malicious hostname showed up in the text report:\n%s", buf.String())
	}
	dir := t.TempDir()
	htmlPath, jsonPath := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.json")
	if err := r.WriteHTML(htmlPath); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteJSON(jsonPath); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(htmlPath)
	if strings.Contains(string(html), "<img src=x") {
		t.Error("the hostname in the HTML report is not escaped")
	}
	js, _ := os.ReadFile(jsonPath)
	var back struct {
		Summary struct {
			Coverage Coverage `json:"coverage"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Summary.Coverage, c) {
		t.Errorf("the coverage in the JSON file differs from what was written:\n%+v\n%+v", back.Summary.Coverage, c)
	}
}
