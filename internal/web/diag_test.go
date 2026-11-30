package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/engine"
	"github.com/r1s1226/rscan/internal/report"
)

func newDiagScan() *Scan {
	return &Scan{subs: map[chan Event]struct{}{}, maxKeep: 100}
}

func sampleDiagnostics() *report.Diagnostics {
	return &report.Diagnostics{
		Entry: []report.EntryOutcome{{URL: "https://t.example/", Status: 302, Redirect: "idp.example.net"}},
		Fetch: &report.FetchHealth{Attempts: 3, Failures: 1,
			Errors: []report.ErrorClass{{Class: report.ErrClassRefused, Count: 1, Example: "x"}}},
		Crawl: &report.CrawlLedger{SigFolded: 37, SigFamilies: 1, OutOfScope: 9,
			TopHosts: []report.HostCount{{Host: "idp.example.net", Count: 7}}},
	}
}

// The web history record always carries the full ledger (in the command-line JSON it is only there
// for degenerate scans), so that even when no cap was reached the UI can still spell out "why
// discovered URLs were not fetched".
func TestFinishKeepsFullDiagnosticsInHistory(t *testing.T) {
	s := newDiagScan()
	res := &engine.Result{
		Report:      report.Build(nil, time.Now(), nil, report.Summary{Pages: 20, Endpoints: 9}), // a normal multi-page scan: no ledger in the report
		Diagnostics: sampleDiagnostics(),
	}
	if res.Report.Summary.Diagnostics != nil {
		t.Fatal("test precondition not met: the report should not carry a ledger")
	}
	s.finish(res, nil, false)
	if s.Summary == nil || s.Summary.Diagnostics == nil || s.Summary.Diagnostics.Crawl.SigFolded != 37 {
		t.Fatalf("the history record should carry the full ledger: %+v", s.Summary)
	}
	if s.Summary.Coverage == nil || s.Summary.Coverage.Any() {
		t.Errorf("the ledger does not affect coverage's zero-filling logic: %+v", s.Summary.Coverage)
	}
	// The engine result's own report is untouched (the command-line JSON is unaffected).
	if res.Report.Summary.Diagnostics != nil {
		t.Error("finish should not modify the engine's report")
	}

	// control: when the engine gives no ledger (nil) it behaves as before, no panic.
	s2 := newDiagScan()
	s2.finish(&engine.Result{Report: report.Build(nil, time.Now(), nil, report.Summary{Pages: 3})}, nil, false)
	if s2.Summary == nil || s2.Summary.Diagnostics != nil {
		t.Errorf("with no ledger there should be none in the record either: %+v", s2.Summary)
	}
}

// An old history file (with no diagnostics) loads, and a new record written out and read back is
// identical.
func TestHistoryRoundTripWithDiagnostics(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com"},"summary":{"requests":10,"pages":2,"endpoints":1,"injection_points":1,
	  "reflected_points":0,"protected_points":0,"payloads_sent":0,"browser_checks":0,"blocked_requests":0,
	  "by_severity":{},"by_kind":{},"by_confidence":{},"coverage":{}}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil || s.Summary == nil || s.Summary.Diagnostics != nil {
		t.Fatalf("reading the old record failed: %v %+v", err, s.Summary)
	}

	n := newDiagScan()
	n.ID, n.Target = "y", "b.com"
	n.Summary = &report.Summary{Pages: 1, Diagnostics: sampleDiagnostics()}
	b, err := json.Marshal(n.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	var back Scan
	if err := json.Unmarshal(b, &back); err != nil || back.Summary.Diagnostics == nil ||
		back.Summary.Diagnostics.Entry[0].Redirect != "idp.example.net" {
		t.Errorf("the round trip failed: %v %+v", err, back.Summary)
	}
}

// The list endpoint omits the ledger (a few KB × tens or hundreds of records would add a few
// hundred KB to every list load), the detail endpoint carries it.
func TestListSummaryOmitsDiagnostics(t *testing.T) {
	full := &report.Summary{Pages: 4, Coverage: &report.Coverage{PagesCapped: 2}, Diagnostics: sampleDiagnostics()}
	got := listSummary(full)
	if got.Diagnostics != nil || got.Pages != 4 || got.Coverage == nil || got.Coverage.PagesCapped != 2 {
		t.Errorf("the list summary should drop the ledger, keep the rest: %+v", got)
	}
	if full.Diagnostics == nil {
		t.Error("the original record must not be modified")
	}
	if listSummary(nil) != nil {
		t.Error("nil should be returned unchanged")
	}
	plain := &report.Summary{Pages: 1}
	if listSummary(plain) != plain {
		t.Error("with no ledger the same pointer should be returned unchanged (no extra allocation)")
	}
}

// The UI rendering the ledger: actually run the render functions in app.js through node (skipped
// when there is no node).
// The point is escaping: host names, URLs and error text all come from the site being scanned, so
// they are treated as untrusted input.
func TestDiagnosticsPanelRendersAndEscapes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI rendering test")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(diagHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harness)
	uiDir, _ := filepath.Abs("ui")
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatalf("the harness output is not JSON: %v\n%s", err, out)
	}
	res := map[string]string{}
	for k, v := range raw {
		var str string
		if json.Unmarshal(v, &str) == nil {
			res[k] = str
		}
	}

	// The dictionary has to be complete (a missing entry is displayed as the key name itself);
	// the dynamic keys the ledger uses (the names of the failure causes) all have to be there too.
	var enKeys []string
	_ = json.Unmarshal(raw["en_keys"], &enKeys)
	if len(enKeys) < 100 {
		t.Fatalf("only read %d English keys, the harness is probably broken", len(enKeys))
	}
	enSet := map[string]bool{}
	for _, k := range enKeys {
		enSet[k] = true
	}
	for _, c := range []string{"dns", "refused", "reset", "timeout", "tls", "budget", "skipped_scope", "skipped_dangerous", "other"} {
		if !enSet["dg_c_"+c] {
			t.Errorf("the ledger's failure-cause name dg_c_%s has to be in the dictionary", c)
		}
	}

	evil := []string{"<img", "<script", "</script"} // once escaped, onerror=alert(1) is only text; with no < it is not a tag
	hostile := res["hostile_en"]
	if hostile == "" {
		t.Fatal("the hostile data rendered empty")
	}
	for _, bad := range evil {
		if strings.Contains(hostile, bad) {
			t.Errorf("the output contains an unescaped %q:\n%s", bad, hostile)
		}
	}
	if !strings.Contains(hostile, "&lt;img") || !strings.Contains(hostile, "&lt;script") {
		t.Errorf("hostile content should be shown escaped:\n%s", hostile)
	}
	// The entry was redirected away: a prominent warning (always expanded) plus the ledger block
	if !strings.Contains(hostile, `class="dg-warn"`) || !strings.Contains(hostile, `<details class="dg" open>`) {
		t.Errorf("when the entry did not get into the site there should be a prominent warning and the ledger should be expanded by default:\n%s", hostile)
	}
	// A normal multi-page scan: only the collapsed ledger block, no prominent warning
	normal := res["normal_en"]
	if strings.Contains(normal, "dg-warn") || !strings.Contains(normal, `<details class="dg">`) || strings.Contains(normal, " open") {
		t.Errorf("a normal scan should have nothing but the collapsed ledger block:\n%s", normal)
	}
	if !strings.Contains(res["hostile_en"], "out of scope") {
		t.Error("the entry warning copy is wrong")
	}
	if res["old_record"] != "" || res["empty_diag"] != "" {
		t.Errorf("an old record / an empty ledger should draw nothing: old=%q empty=%q", res["old_record"], res["empty_diag"])
	}
	// Every ledger field has the wrong type (number, string, array, null): it must not throw, and it
	// must not draw the ledger block either (with only 1 page fetched the entry warning should still
	// be there, it only looks at pages / endpoints).
	if res["garbage"] == "" || strings.Contains(res["garbage"], "<details") {
		t.Errorf("garbage data should leave only the entry warning, with no ledger block: %q", res["garbage"])
	}
	if !strings.Contains(res["zero_pages"], "connection refused") {
		t.Errorf("with 0 pages the main failure cause should be named: %q", res["zero_pages"])
	}
	// An unknown failure-cause string must not make the UI display the key name
	if strings.Contains(res["unknown_class"], "dg_c_") {
		t.Errorf("an unknown failure cause should not leak the key name: %q", res["unknown_class"])
	}
}

const diagHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');

const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('cannot find esc');
const a = app.indexOf('// ---------- crawl ledger (summary.diagnostics) ----------');
const b = app.indexOf('function renderCover(live) {');
if (a < 0 || b < a) throw new Error('cannot find the ledger render function');
const region = app.slice(a, b);

const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' },
  document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + escMatch[0] + '\n' + region + '\n' + ` + "`" + `
const evilHost = '<img src=x onerror=alert(1)>';
const evilUrl = '"><script>alert(2)</script>';
const hostile = {
  pages: 1, endpoints: 0,
  diagnostics: {
    entry: [{ url: evilUrl, status: 302, redirect_host: evilHost }],
    fetch: { attempts: 2, failures: 1, errors: [{ class: 'refused', count: 1, example: evilUrl }], status: [{ bucket: '<b>x</b>', count: 1 }] },
    crawl: { sig_folded: 5, sig_families: 1, top_folds: [{ shape: evilHost, count: 5, example: evilUrl }],
      out_of_scope: 3, top_hosts: [{ host: evilHost, count: 3 }], sibling_hosts: [{ host: evilHost, count: 1 }],
      excluded: 1, dangerous: 1, danger_samples: [{ url: evilUrl, keyword: evilHost }], leftover_at_stop: 4, leftover_seeds: 2 },
    render: { pages_rendered: 3, render_failed: 1, render_timeouts: 1, browser_requests_seen: 40, offsite_stub_renders: 1 },
  },
};
const normal = { pages: 30, endpoints: 12, diagnostics: { crawl: { sig_folded: 7, sig_families: 2 } } };
out.hostile_en = diagHtml(hostile);
out.normal_en = diagHtml(normal);
out.old_record = diagHtml({ pages: 5, endpoints: 2 });
out.empty_diag = diagHtml({ pages: 5, diagnostics: {} });
out.garbage = diagHtml({ pages: 1, diagnostics: { entry: 5, fetch: 'x', crawl: [], render: null } });
out.zero_pages = diagHtml({ pages: 0, diagnostics: { fetch: { attempts: 3, failures: 3, errors: [{ class: 'refused', count: 3, example: 'dial tcp: refused' }] } } });
out.unknown_class = diagHtml({ pages: 0, diagnostics: { fetch: { attempts: 1, failures: 1, errors: [{ class: 'zzz', count: 1 }] } } });
` + "`" + `, ctx);
ctx.out.en_keys = vm.runInContext('Object.keys(DICT.en)', ctx);
process.stdout.write(JSON.stringify(ctx.out));
`
