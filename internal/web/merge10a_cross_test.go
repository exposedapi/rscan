package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Merged cross-test (V10a): the coverage panel recognises the fields of both patches on its own -
// the query string probe switched off per host (RL2F) and the suggestion for the adjustable caps
// (RL3F). Both patches changed coverageOf's any and renderCover, so getting one spot wrong in the
// merge makes one patch's notice stop appearing.

const mergedHostileHost = "<img src=x onerror=alert(1)>.example.com"

func nodeOrSkip(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI rendering test")
	}
	return node
}

// renderCoverBoth runs the whole of app.js inside node, renders the coverage panel with cov and
// returns the rendered HTML.
func renderCoverBoth(t *testing.T, node, cov string) map[string]string {
	t.Helper()
	uiDir, _ := filepath.Abs("ui")
	harness, _ := filepath.Abs(filepath.Join("testdata", "render_cover_harness.js"))
	out, err := exec.Command(node, harness, uiDir, cov).CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var res map[string]string
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the harness output is not JSON: %v\n%s", err, out)
	}
	return res
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Both patches' fields appear together: both kinds of notice are in the panel, the hostile hostname
// is escaped everywhere, and there is no undefined / NaN / exposed key name.
func TestMergedCoveragePanelRendersBothTogether(t *testing.T) {
	node := nodeOrSkip(t)
	cov := mustJSON(t, map[string]any{
		// Already there: the deep-mining quota and robots/sitemap were blocked (RL3F's suggestions hang off them)
		"deep_over_quota": 40, "well_known_dropped": 200, "pages_capped": 9,
		"hosts_dropped": 2, "hosts_dropped_names": []string{mergedHostileHost},
		"host_pages_capped": 5, "host_caps": []map[string]any{{"host": mergedHostileHost, "dropped": 5}},
		// RL2F
		"query_probe_off_count": 3, "query_probe_off_hosts": []string{mergedHostileHost, "noisy.example.com", "*"},
		// RL3F
		"cap_advice": map[string]any{
			"deep":         map[string]any{"limit": 60, "host_share": 30, "over_global": 5, "over_host": 11, "need_global": 71, "need_host": 41, "max_effective_global": 6000},
			"sitemap":      map[string]any{"cap": 500, "need": 700, "max_effective": 2500, "bound_by": "max_pages"},
			"host_entries": map[string]any{"per_host": 15, "total": 300, "per_host_dropped": 7, "total_dropped": 150, "need_per_host": 40, "need_total": 450, "max_effective_per_host": 50, "max_effective_total": 1200},
		},
	})
	res := renderCoverBoth(t, node, cov)
	marks := []string{
		"DOM query-string probe",  // RL2F (cv_qp_off)
		"noisy.example.com",       // RL2F host list
		"global quota is 60",      // RL3F cv_deep_adv
		"per-host share is 30",    // RL3F cv_deep_adv
		"the adoption cap is 500", // RL3F cv_wk_adv
		"per-host cap is 15",      // RL3F cv_wkh_adv
		"total cap is 300",        // RL3F cv_wkh_adv
		"<b>Deep-mining quota · global</b> 60 → <b>71</b>", // RL3F curShown: the current value is the effective value the engine recorded, not "auto"
		`id="cvGo"`,
	}
	html := res["en"]
	if html == "" {
		t.Fatal("nothing was rendered")
	}
	for _, m := range marks {
		if !strings.Contains(html, m) {
			t.Errorf("the panel is missing %q:\n%s", m, html)
		}
	}
	if strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert(1)>") {
		t.Errorf("the hostname was not escaped, an executable tag appeared in the panel:\n%s", html)
	}
	if strings.Count(html, "&lt;img") < 2 {
		t.Errorf("the hostile names of the query string probe host and of the dropped host should both appear in escaped form, actually %d:\n%s", strings.Count(html, "&lt;img"), html)
	}
	for _, bad := range []string{"undefined", "NaN", "[object", "cv_", "null"} {
		if strings.Contains(html, bad) {
			t.Errorf("the panel should not contain %q:\n%s", bad, html)
		}
	}
}

// When each patch's fields appear on their own the panel has to appear too (coverageOf's any misses
// nothing); with only the descriptive fields it does not appear.
func TestMergedCoveragePanelAnyEachAlone(t *testing.T) {
	node := nodeOrSkip(t)
	cases := []struct {
		name string
		cov  string
		want bool
	}{
		{"RL2 total", `{"query_probe_off_count":1}`, true},
		{"RL2 total + host list", `{"query_probe_off_count":2,"query_probe_off_hosts":["a.example.com","b.example.com"]}`, true},
		{"RL3 breakdown only (the count it hangs off did not hit the cap)", `{"cap_advice":{"deep":{"limit":60,"host_share":30,"need_global":71}}}`, false},
		{"RL3 breakdown + deep-mining quota blocked", `{"deep_over_quota":5,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_global":5,"need_global":65}}}`, true},
		{"RL3 breakdown + robots/sitemap blocked", `{"well_known_dropped":9,"cap_advice":{"sitemap":{"cap":500,"need":700,"max_effective":2500}}}`, true},
		{"both together", `{"query_probe_off_count":1,"deep_over_quota":2,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_global":2,"need_global":62}}}`, true},
		{"empty", `{}`, false},
	}
	for _, tc := range cases {
		res := renderCoverBoth(t, node, tc.cov)
		got := strings.Contains(res["en"], `class="cover"`)
		if got != tc.want {
			t.Errorf("%s: the panel appears = %v, want %v:\n%s", tc.name, got, tc.want, res["en"])
		}
	}
	// With only the RL2F gap the panel says just its own piece (not RL3F's suggestion wording); with
	// only RL3F it does not say RL2F's piece.
	qp := renderCoverBoth(t, node, `{"query_probe_off_count":2,"query_probe_off_hosts":["a.example.com"]}`)
	capOnly := renderCoverBoth(t, node, `{"deep_over_quota":5,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_host":5,"need_host":35}}}`)
	if !strings.Contains(qp["en"], "a.example.com") || strings.Contains(qp["en"], "per-host share is") {
		t.Errorf("the notice for RL2F on its own is wrong:\n%s", qp["en"])
	}
	if strings.Contains(capOnly["en"], "DOM query-string probe") || !strings.Contains(capOnly["en"], "per-host share is 30") {
		t.Errorf("the notice for RL3F on its own is wrong:\n%s", capOnly["en"])
	}
}

// The current value of the deep-mining global quota: when the breakdown carries no effective value
// it says "auto", not NaN / undefined / 0.
func TestMergedCoveragePanelDeepGlobalShowsAutoWithoutLimit(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{"deep_over_quota":5,"cap_advice":{"deep":{"host_share":30,"over_global":5,"need_global":71}}}`)
	if !strings.Contains(res["en"], "<b>Deep-mining quota · global</b> auto → <b>71</b>") {
		t.Errorf("with no effective value the current value should read auto:\n%s", res["en"])
	}
}

// Old records: when only the counts RL3F hangs off are there and the breakdown is missing, the panel
// points the way to the advanced parameters and no undefined appears; missing RL2F fields do not
// affect it.
func TestMergedCoveragePanelOldRecordsStillRender(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{"deep_over_quota":5,"well_known_dropped":9,"query_probe_off_count":1}`)
	html := res["en"]
	for _, bad := range []string{"undefined", "NaN", "[object", "cv_"} {
		if strings.Contains(html, bad) {
			t.Errorf("the panel for an old record should not contain %q:\n%s", bad, html)
		}
	}
	if !strings.Contains(res["en"], "Advanced") {
		t.Errorf("an old record should point the way to Advanced:\n%s", res["en"])
	}
}

// Nothing hit a cap and nothing was switched off: the panel is not drawn at all (just as before the
// merge).
func TestMergedCoveragePanelEmptyWhenNothingHappened(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{}`)
	if strings.Contains(res["en"], `class="cover"`) {
		t.Errorf("with no gap at all the coverage panel should not be drawn:\n%s", res["en"])
	}
}

// One dictionary must not contain a duplicate key (the later one silently shadows the earlier one -
// the easiest hole to fall into when merging two patches), the keys each of the two patches added are
// all present, and every key the UI calls directly is in the dictionary.
//
// The Chinese locale has been removed, so there is no second dictionary left to pair the keys against;
// what remains is the English-completeness check.
func TestMergedI18nNoDuplicatesAndUsedKeys(t *testing.T) {
	node := nodeOrSkip(t)
	dir := t.TempDir()
	harness := filepath.Join(dir, "parity.js")
	const js = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' }, document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8'), ctx);
vm.runInContext("out.en = Object.keys(DICT.en);" +
  "out.enFn = Object.keys(DICT.en).filter(k => typeof DICT.en[k] === 'function');", ctx);
process.stdout.write(JSON.stringify(ctx.out));
`
	if err := os.WriteFile(harness, []byte(js), 0o644); err != nil {
		t.Fatal(err)
	}
	uiDir, _ := filepath.Abs("ui")
	cmd := exec.Command(node, harness)
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var d struct {
		En, EnFn []string
	}
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, out)
	}
	set := func(xs []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range xs {
			m[x] = true
		}
		return m
	}
	en := set(d.En)
	// With one dictionary there is nothing to compare the function-valued keys against, so what is
	// left is the invariant that the formatters are still functions: a wholesale DICT rewrite that
	// turned them into plain strings would still be caught here.
	if len(d.EnFn) == 0 {
		t.Error("no key in the dictionary has a function value any more, the formatters were probably stringified")
	}
	for _, k := range []string{"cv_qp_off", "cv_deep_adv", "cv_wk_adv", "cv_wkh_adv", "cv_cap_old", "f_auto", "f_deepf", "f_smap", "f_hostn", "f_hostt"} {
		if !en[k] {
			t.Errorf("the dictionary is missing %q", k)
		}
	}
	// The source must not carry a duplicate key inside one and the same dictionary block.
	src, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	keyRe := regexp.MustCompile(`^    ([A-Za-z_][A-Za-z0-9_]*)\s*:`)
	block := ""
	counts := map[string]int{}
	for _, ln := range strings.Split(string(src), "\n") {
		switch {
		case strings.HasPrefix(ln, "  en: {") && block == "":
			block = "en"
		case strings.HasPrefix(ln, "  },") || strings.HasPrefix(ln, "};"):
			// Other constants after DICT have an en block of their own, so only the one inside
			// DICT (the first) is counted.
			if block == "en" {
				block = "done"
			}
		default:
			if block == "en" {
				if m := keyRe.FindStringSubmatch(ln); m != nil {
					counts[m[1]]++
				}
			}
		}
	}
	if len(counts) < 100 {
		t.Fatalf("only %d keys were parsed out, the parse rule has most likely stopped working", len(counts))
	}
	for k, n := range counts {
		if n != 1 {
			t.Errorf("key %q appears %d times in the dictionary", k, n)
		}
	}
	app, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`\bt\('([a-z][a-z0-9_]*)'\s*[,)]`).FindAllStringSubmatch(string(app), -1) {
		used[m[1]] = true
	}
	if len(used) < 30 {
		t.Fatalf("only %d keys were parsed out, the parse rule has most likely stopped working", len(used))
	}
	for k := range used {
		if !en[k] {
			t.Errorf("%q, used by app.js, is missing from the dictionary", k)
		}
	}
}
