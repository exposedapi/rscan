package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// How the five adjustable fixed caps (crawler.CapOptions) are wired up in the web UI:
// request field -> validation -> engine options -> record -> the UI input boxes and the coverage panel.

// Not passed / passed as 0 / passed as the default value: in every case what the engine gets is "no
// cap was changed at all", and the default scan is word for word the same.
func TestCapOptionsDefaultRequestChangesNothing(t *testing.T) {
	for name, req := range map[string]ScanRequest{
		"default":              {Target: "*.example.com"},
		"all 0":                {Target: "*.example.com", DeepFetches: 0, DeepPerHost: 0, SitemapEntries: 0, HostEntries: 0, HostEntriesTotal: 0},
		"default values given": {Target: "*.example.com", DeepPerHost: 30, SitemapEntries: 500, HostEntries: 15, HostEntriesTotal: 300},
	} {
		_, opts, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !opts.Caps.IsZero() {
			t.Errorf("%s: no cap should have been changed: %+v", name, opts.Caps)
		}
	}
}

// A value that was filled in is handed to the engine unchanged.
func TestCapOptionsReachTheEngine(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "*.example.com",
		DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 800, HostEntries: 30, HostEntriesTotal: 600})
	if err != nil {
		t.Fatal(err)
	}
	want := crawler.CapOptions{DeepFetches: 400, DeepPerHost: 60, SitemapEntries: 800, HostEntries: 30, HostEntriesTotal: 600}
	if opts.Caps != want {
		t.Errorf("the caps the engine got are wrong: %+v, want %+v", opts.Caps, want)
	}
	// The other options are unaffected.
	if opts.PagesPerHost != DefaultPagesPerHost || opts.MaxHosts != defaultMaxHosts {
		t.Errorf("other options were changed along with them: %+v", opts)
	}
}

// Validation: over the maximum, negative numbers, both refused, and the error names which item it is
// and what the maximum is; exactly equal to the maximum passes.
func TestCapOptionsValidationInWeb(t *testing.T) {
	cases := []struct {
		name string
		req  ScanRequest
		want []string
	}{
		{"deep-mining global", ScanRequest{Target: "example.com", DeepFetches: 5001}, []string{"deepFetches", "5000"}},
		{"deep-mining per-host", ScanRequest{Target: "example.com", DeepPerHost: 501}, []string{"deepPerHost", "500"}},
		{"site entries", ScanRequest{Target: "example.com", SitemapEntries: 50001}, []string{"sitemapEntries", "50000"}},
		{"per-host entries", ScanRequest{Target: "example.com", HostEntries: 201}, []string{"hostEntries", "200"}},
		{"total entries", ScanRequest{Target: "example.com", HostEntriesTotal: 5001}, []string{"hostEntriesTotal", "5000"}},
		{"negative number", ScanRequest{Target: "example.com", DeepPerHost: -1}, []string{"negative"}},
	}
	for _, c := range cases {
		_, _, err := buildScanConfig(c.req)
		if err == nil {
			t.Errorf("%s: should have errored", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: the error is missing %q: %v", c.name, w, err)
			}
		}
	}
	atMax := ScanRequest{Target: "example.com", DeepFetches: 5000, DeepPerHost: 500, SitemapEntries: 50000, HostEntries: 200, HostEntriesTotal: 5000}
	if _, _, err := buildScanConfig(atMax); err != nil {
		t.Errorf("exactly equal to the maximum should pass: %v", err)
	}
	// Manager.Start carries this error back to the caller, it does not quietly clamp the value down
	// and start the scan anyway.
	m := NewManager("")
	if s, err := m.Start(ScanRequest{Target: "example.com", DeepFetches: 99999}); err == nil || s != nil {
		t.Errorf("Start should refuse a request that is over the limit: %v", err)
	}
}

// The record: a value that was filled in is noted down unchanged (only then does "scan it again"
// carry the right thing), and one that was not filled in is still 0.
func TestCapOptionsAreRecordedInOpts(t *testing.T) {
	req := ScanRequest{Target: "example.com", DeepFetches: 400, HostEntries: 30}
	cfg, opts, err := buildScanConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	got := effectiveRequest(req, cfg, opts)
	if got.DeepFetches != 400 || got.HostEntries != 30 || got.DeepPerHost != 0 || got.SitemapEntries != 0 || got.HostEntriesTotal != 0 {
		t.Errorf("the record is wrong: %+v", got)
	}
	// Still there after a JSON round-trip (the history written to disk).
	b, _ := json.Marshal(got)
	var back ScanRequest
	if err := json.Unmarshal(b, &back); err != nil || back != got {
		t.Errorf("the JSON round-trip lost fields: %v\n%+v\n%+v", err, got, back)
	}
	if !strings.Contains(string(b), `"deepFetches":400`) || !strings.Contains(string(b), `"hostEntries":30`) {
		t.Errorf("the JSON field names are wrong: %s", b)
	}
}

// An old history file does not have these few items; it reads in without an error and the values are
// 0 (= the default).
func TestOldHistoryWithoutCapFieldsLoads(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,"rate":20,"concurrency":10,
	  "pagesPerHost":200,"cookie":"","wildcard":true}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("old record would not load: %v", err)
	}
	o := s.Opts
	if o.DeepFetches != 0 || o.DeepPerHost != 0 || o.SitemapEntries != 0 || o.HostEntries != 0 || o.HostEntriesTotal != 0 {
		t.Errorf("fields an old record does not have should be zero values: %+v", o)
	}
	// Scan it again: zero values still pass validation, and change no cap.
	if _, opts, err := buildScanConfig(o); err != nil || !opts.Caps.IsZero() {
		t.Errorf("rerunning the config from an old record should be identical to the default: err=%v caps=%+v", err, opts.Caps)
	}
}

func readUI(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("ui", name))
	if err != nil {
		t.Fatalf("reading ui/%s failed: %v", name, err)
	}
	return string(b)
}

// The default and maximum values shown in the UI come from this Go copy: they are pinned together, so
// any drift is reported on the spot.
func TestWebUICapDefaultsAndMaximaMatchGo(t *testing.T) {
	src := readUI(t, "app.js")
	def := map[string]int{
		"deepFetches": 0, // the default is "automatic from the request budget", the input box is left empty
		"deepPerHost": crawler.DefaultDeepPerHost, "sitemapEntries": crawler.DefaultSitemapEntries,
		"hostEntries": crawler.DefaultHostEntries, "hostEntriesTotal": crawler.DefaultHostEntriesTotal,
	}
	max := map[string]int{
		"deepFetches": crawler.MaxDeepFetchesOpt, "deepPerHost": crawler.MaxDeepPerHostOpt,
		"sitemapEntries": crawler.MaxSitemapEntriesOpt, "hostEntries": crawler.MaxHostEntriesOpt,
		"hostEntriesTotal": crawler.MaxHostEntriesTotalOpt,
	}
	grab := func(block, key string) (int, bool) {
		m := regexp.MustCompile(`\b` + key + `\s*:\s*(\d+)`).FindStringSubmatch(block)
		if m == nil {
			return 0, false
		}
		n, _ := strconv.Atoi(m[1])
		return n, true
	}
	dStart := strings.Index(src, "const DEFAULTS =")
	dEnd := strings.Index(src, "const CAP_MAX =")
	mEnd := strings.Index(src, "const CAP_KEYS")
	if dStart < 0 || dEnd < dStart || mEnd < dEnd {
		t.Fatal("cannot find the DEFAULTS / CAP_MAX definitions in app.js")
	}
	for k, want := range def {
		if got, ok := grab(src[dStart:dEnd], k); !ok || got != want {
			t.Errorf("DEFAULTS.%s: web UI %d (found=%v), Go side %d", k, got, ok, want)
		}
	}
	for k, want := range max {
		if got, ok := grab(src[dEnd:mEnd], k); !ok || got != want {
			t.Errorf("CAP_MAX.%s: web UI %d (found=%v), Go side %d", k, got, ok, want)
		}
	}
	// Every key is registered in ADV_KEYS / ADV_LABEL; only then is the input box drawn, read, and
	// covered by "Reset to defaults".
	for k := range def {
		if !regexp.MustCompile(`\b` + k + `: 'f_`).MatchString(src) {
			t.Errorf("ADV_LABEL is missing %s", k)
		}
	}
	if !strings.Contains(src, "...CAP_KEYS]") {
		t.Error("ADV_KEYS must include CAP_KEYS")
	}
}

const capUIHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('cannot find esc');
const slice = (from, to) => {
  const a = app.indexOf(from), b = app.indexOf(to, a);
  if (a < 0 || b < a) throw new Error('cannot find ' + from + ' .. ' + to);
  return app.slice(a, b);
};
const defs = slice('const DEFAULTS =', 'const FLAG_KEYS');
const sug = slice('const SUG_MAX =', '// ---------- crawl ledger');
const adv = slice('const MAX_PARAM', '// loadRecent sits below the new-scan page');
const flags = slice('const FLAG_KEYS', '// form draft');
const chipsFn = slice('function optsChips', '// coverageOf');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' },
  document: { documentElement: {} }, out: {}, toasts: [], els: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + escMatch[0] + '\n' + defs + '\n' + flags + '\n' + chipsFn + '\n' + sug + '\n' + adv + '\n' + ` + "`" + `
const $ = (sel) => (sel.startsWith('#') ? els[sel.slice(1)] : null);
const toast = (m) => toasts.push(m);
const fresh = (vals) => {
  for (const k of ADV_KEYS) els[k] = { value: vals[k] === undefined ? '' : String(vals[k]), validity: {}, focus() {}, classList: {} };
};

// ---- suggested values: from the itemised ledger the engine recorded ----
const deepCov = { deep_over_quota: 11, cap_advice: { deep: { limit: 120, host_share: 30, over_host: 11, need_host: 41, bytes_cap_mb: 256 } } };
const globalCov = { deep_over_quota: 30, cap_advice: { deep: { limit: 120, host_share: 500, over_global: 30, need_global: 3000, max_effective_global: 2000, bytes_cap_mb: 256 } } };
const wkCov = { well_known_dropped: 300, cap_advice: {
  sitemap: { cap: 500, need: 3000, max_effective: 2500, bound_by: 'max_pages' },
  host_entries: { per_host: 15, total: 300, per_host_dropped: 30, total_dropped: 150, need_per_host: 40, need_total: 1500, max_effective_total: 1200 } } };
const pagesBound = { well_known_dropped: 10, cap_advice: { host_entries: { per_host: 20, total: 300, per_host_dropped: 20, need_per_host: 40, per_host_bound_by_pages: true } } };
const o = { maxRequests: 60000, maxPages: 5000 };
// The global quota is exactly used up and only the per-host share is holding anyone back: the engine still gives need_global, and both items appear together in the suggestion (adjusting only the per-host one would squeeze out the hosts behind it).
const tightCov = { deep_over_quota: 30, cap_advice: { deep: { limit: 120, host_share: 30, over_host: 30, need_host: 60, need_global: 150, max_effective_global: 5000, bytes_cap_mb: 256 } } };
// Once the per-host value is raised the total hits the ceiling (the default was never held back by the total): need_total is still given; when the per-host number wanted (40) exceeds half of the page count (25), only 25 is suggested.
const futureCov = { well_known_dropped: 450, cap_advice: { host_entries: { per_host: 15, total: 300, per_host_dropped: 450, need_per_host: 40, max_effective_per_host: 25, need_total: 500, max_effective_total: 1200 } } };
out.sug_deep = suggest(deepCov, o, null);
out.sug_global = suggest(globalCov, o, null);
out.sug_wk = suggest(wkCov, o, null);
out.sug_pages_bound = suggest(pagesBound, o, null);
out.sug_tight = suggest(tightCov, o, null);
out.sug_future = suggest(futureCov, o, null);
out.sug_old = suggest({ deep_over_quota: 5, well_known_dropped: 5 }, o, null);
out.sug_already = suggest(deepCov, { ...o, deepPerHost: 50 }, null);
out.deep_en = t('cv_deep_adv', deepCov.cap_advice.deep);
out.global_en = t('cv_deep_adv', globalCov.cap_advice.deep);
out.sitemap_en = t('cv_wk_adv', wkCov.cap_advice.sitemap);
out.hosts_en = t('cv_wkh_adv', wkCov.cap_advice.host_entries);
out.pagesbound_en = t('cv_wkh_adv', pagesBound.cap_advice.host_entries);
out.tight_en = t('cv_deep_adv', tightCov.cap_advice.deep);
out.future_en = t('cv_wkh_adv', futureCov.cap_advice.host_entries);
out.old_en = t('cv_cap_old');
out.bad_cap_en = t('bad_cap', t('f_deepp'), '500');

// ---- reading the input boxes ----
const run = (vals) => { toasts.length = 0; fresh(vals); const r = readAdvanced(); return { r, toasts: toasts.slice() }; };
out.blank = run({});
out.deep0 = run({ deepFetches: '0' });
out.deepNeg = run({ deepFetches: '-1' });
out.perHost0 = run({ deepPerHost: '0' });
out.ok_max = run({ deepFetches: '5000', deepPerHost: '500', sitemapEntries: '50000', hostEntries: '200', hostEntriesTotal: '5000' });
out.over = {};
for (const [k, v] of [['deepFetches', 5001], ['deepPerHost', 501], ['sitemapEntries', 50001], ['hostEntries', 201], ['hostEntriesTotal', 5001]]) {
  out.over[k] = run({ [k]: String(v) });
}
out.frac = run({ hostEntries: '2.5' });
out.defaults = DEFAULTS;

// ---- the parameter chips under a history entry title: of the five caps, only the changed ones are listed ----
const chipText = (o) => optsChips(o).replace(/<[^>]*>/g, ' ').replace(/ +/g, ' ').trim();
out.chips_default = chipText({ depth: 3, deepFetches: 0, deepPerHost: 30, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 300 });
out.chips_changed = chipText({ depth: 3, deepFetches: 0, deepPerHost: 60, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 450 });
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`

func runCapUIHarness(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI rendering test")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(capUIHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harness)
	uiDir, _ := filepath.Abs("ui")
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	res := map[string]json.RawMessage{}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the harness output is not JSON: %v\n%s", err, out)
	}
	return res
}

func capStr(t *testing.T, res map[string]json.RawMessage, key string) string {
	t.Helper()
	var s string
	if err := json.Unmarshal(res[key], &s); err != nil {
		t.Fatalf("%s is not a string: %s", key, res[key])
	}
	return s
}

// The suggested values in the coverage panel are taken from the engine's itemised ledger; the ones
// held down by the budget / the page count take "the largest value that can take effect right now";
// an old record does not hand out wild suggestions.
func TestCapSuggestionsFollowEngineAdvice(t *testing.T) {
	res := runCapUIHarness(t)
	num := func(key, field string) float64 {
		var m map[string]float64
		if err := json.Unmarshal(res[key], &m); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return m[field]
	}
	has := func(key, field string) bool {
		var m map[string]float64
		_ = json.Unmarshal(res[key], &m)
		_, ok := m[field]
		return ok
	}
	if num("sug_deep", "deepPerHost") != 41 || has("sug_deep", "deepFetches") {
		t.Errorf("only the per-host share hit the ceiling: only deepPerHost=41 should be suggested: %s", res["sug_deep"])
	}
	// The global need is 3000 but at most 2000 can take effect under this budget: suggest 2000
	// (filling in a bigger number will not make any more of it take effect).
	if num("sug_global", "deepFetches") != 2000 {
		t.Errorf("the global suggestion should take the largest value that can take effect right now, 2000: %s", res["sug_global"])
	}
	if num("sug_wk", "sitemapEntries") != 2500 || num("sug_wk", "hostEntries") != 40 || num("sug_wk", "hostEntriesTotal") != 1200 {
		t.Errorf("the site / host entries suggestions are wrong: %s", res["sug_wk"])
	}
	// The per-host entries count is held down by Pages per host: adjusting it is useless, so it is
	// not suggested.
	if has("sug_pages_bound", "hostEntries") {
		t.Errorf("hostEntries should not be suggested when it is held down by Pages per host: %s", res["sug_pages_bound"])
	}
	// The global quota is exactly used up: both items are suggested together (adjusting only the
	// per-host share would squeeze out the hosts further down the queue).
	if num("sug_tight", "deepPerHost") != 60 || num("sug_tight", "deepFetches") != 150 {
		t.Errorf("when the global quota is exactly used up both deepPerHost=60 and deepFetches=150 should be suggested: %s", res["sug_tight"])
	}
	// The total need is recomputed after the per-host value is raised, and the per-host suggestion is
	// clamped to within half of the page count: the two come as a set, and neither of them on its own
	// ends up squeezing out what was adopted by default.
	if num("sug_future", "hostEntries") != 25 || num("sug_future", "hostEntriesTotal") != 500 {
		t.Errorf("hostEntries=25 (half of the page count) and hostEntriesTotal=500 should be suggested: %s", res["sug_future"])
	}
	// An old record has no itemised ledger: these items are not suggested (the copy points the way).
	for _, k := range []string{"deepFetches", "deepPerHost", "sitemapEntries", "hostEntries", "hostEntriesTotal"} {
		if has("sug_old", k) {
			t.Errorf("an old record should not suggest %s: %s", k, res["sug_old"])
		}
	}
	// One already raised to 50 is not suggested the smaller 41 any more.
	if has("sug_already", "deepPerHost") {
		t.Errorf("nothing should be suggested once the current value is no smaller than the suggested one: %s", res["sug_already"])
	}

	deep, global := capStr(t, res, "deep_en"), capStr(t, res, "global_en")
	for _, s := range []string{"30", "41"} {
		if !strings.Contains(deep, s) {
			t.Errorf("deep_en is missing %q: %s", s, deep)
		}
	}
	for _, s := range []string{"120", "3,000", "2,000"} {
		if !strings.Contains(global, s) {
			t.Errorf("global_en is missing %q: %s", s, global)
		}
	}
	if sm := capStr(t, res, "sitemap_en"); !strings.Contains(sm, "3,000") || !strings.Contains(sm, "2,500") {
		t.Errorf("sitemap_en is missing the suggested value and the largest effective value: %s", sm)
	}
	if h := capStr(t, res, "hosts_en"); !strings.Contains(h, "40") || !strings.Contains(h, "1,500") || !strings.Contains(h, "1,200") {
		t.Errorf("hosts_en is missing numbers: %s", h)
	}
	if pb := capStr(t, res, "pagesbound_en"); strings.Contains(pb, "40") || !strings.Contains(pb, "20") {
		t.Errorf("pagesbound_en should say it is held at 20, and not suggest 40: %s", pb)
	}
	if tight := capStr(t, res, "tight_en"); !strings.Contains(tight, "150") || !strings.Contains(tight, "60") {
		t.Errorf("tight_en is missing the global suggestion 150 or the per-host suggestion 60: %s", tight)
	}
	if fut := capStr(t, res, "future_en"); !strings.Contains(fut, "500") || !strings.Contains(fut, "25") || !strings.Contains(fut, "40") {
		t.Errorf("future_en is missing the total 500 / half the page count 25 / the per-host 40: %s", fut)
	}
	for _, k := range []string{"old_", "bad_cap_"} {
		if s := capStr(t, res, k+"en"); s == "" || strings.HasPrefix(s, "cv_") || strings.HasPrefix(s, "bad_") {
			t.Errorf("%sen has no copy: %q", k, s)
		}
	}
}

// Reading the input boxes: left empty = the default (deep-mining global 0 = automatic); an explicit 0
// is only allowed for deep-mining global; over the maximum it errors on the spot and names the
// maximum.
func TestCapInputsAreValidatedInTheBrowser(t *testing.T) {
	res := runCapUIHarness(t)
	type run struct {
		R      map[string]float64 `json:"r"`
		Toasts []string           `json:"toasts"`
	}
	get := func(key string) run {
		var r run
		if err := json.Unmarshal(res[key], &r); err != nil {
			t.Fatalf("%s: %v (%s)", key, err, res[key])
		}
		return r
	}
	blank := get("blank")
	if blank.R == nil || blank.R["deepFetches"] != 0 || blank.R["deepPerHost"] != 30 || blank.R["sitemapEntries"] != 500 ||
		blank.R["hostEntries"] != 15 || blank.R["hostEntriesTotal"] != 300 {
		t.Errorf("all left empty should yield the default values: %+v", blank)
	}
	if d := get("deep0"); d.R == nil || d.R["deepFetches"] != 0 {
		t.Errorf("an explicit 0 (= automatic) for deep-mining global should be allowed: %+v", d)
	}
	if d := get("deepNeg"); d.R != nil || len(d.Toasts) == 0 {
		t.Errorf("a negative number should error: %+v", d)
	}
	if d := get("perHost0"); d.R != nil || len(d.Toasts) == 0 {
		t.Errorf("0 for deep-mining per-host should error (only deep-mining global allows 0): %+v", d)
	}
	if m := get("ok_max"); m.R == nil || m.R["deepFetches"] != 5000 || m.R["hostEntriesTotal"] != 5000 {
		t.Errorf("exactly equal to the maximum should pass: %+v", m)
	}
	var over map[string]run
	if err := json.Unmarshal(res["over"], &over); err != nil {
		t.Fatal(err)
	}
	max := map[string]string{"deepFetches": "5,000", "deepPerHost": "500", "sitemapEntries": "50,000", "hostEntries": "200", "hostEntriesTotal": "5,000"}
	for k, m := range max {
		r := over[k]
		if r.R != nil || len(r.Toasts) != 1 || !strings.Contains(r.Toasts[0], m) {
			t.Errorf("%s over the maximum should error and name the maximum %s: %+v", k, m, r)
		}
	}
	if f := get("frac"); f.R != nil || len(f.Toasts) == 0 {
		t.Errorf("a fractional number should error: %+v", f)
	}
}

// The chips under a history entry title list only the caps that were changed: one filled in with
// exactly the default number (the web UI always sends them) does not take up space.
func TestCapChipsListOnlyChangedValues(t *testing.T) {
	res := runCapUIHarness(t)
	def := capStr(t, res, "chips_default")
	for _, bad := range []string{"30", "500", "15", "300"} {
		if strings.Contains(def, bad) {
			t.Errorf("no chip %q should appear when every cap is at its default: %q", bad, def)
		}
	}
	changed := capStr(t, res, "chips_changed")
	if !strings.Contains(changed, "60") || !strings.Contains(changed, "450") {
		t.Errorf("the caps that were changed (60 / 450) should be listed: %q", changed)
	}
	if strings.Contains(changed, "500") || strings.Contains(changed, " 15") {
		t.Errorf("the caps that were not changed (500 / 15) should not be listed: %q", changed)
	}
}

// The newly added copy is all in the dictionary, one key each.
func TestCapI18nKeysExist(t *testing.T) {
	src := readUI(t, "i18n.js")
	enStart := strings.Index(src, "\n  en: {")
	if enStart < 0 {
		t.Fatal("cannot find the en block in i18n.js")
	}
	en := src[enStart:]
	for _, k := range []string{"cap_intro", "f_auto", "f_deepf", "f_deepf_hint", "f_deepp", "f_deepp_hint", "f_smap", "f_smap_hint",
		"f_hostn", "f_hostn_hint", "f_hostt", "f_hostt_hint", "bad_cap", "cv_cap_old", "cv_deep_adv", "cv_wk_adv", "cv_wkh_adv"} {
		re := regexp.MustCompile(`\b` + k + `:`)
		if !re.MatchString(en) {
			t.Errorf("the English is missing %s", k)
		}
	}
	// The input-box hints have to state the cost (requests / memory / pages): the user needs to know
	// what it costs before raising a limit.
	for _, k := range []string{"f_deepf_hint", "f_deepp_hint", "f_smap_hint"} {
		m := regexp.MustCompile(k+`: '([^']*)'`).FindAllStringSubmatch(src, -1)
		if len(m) != 1 {
			t.Fatalf("%s should appear exactly once: %d", k, len(m))
		}
		if !strings.Contains(strings.ToLower(m[0][1]), "request") {
			t.Errorf("the hint for %s has to state the cost (requests): en=%q", k, m[0][1])
		}
	}
}
