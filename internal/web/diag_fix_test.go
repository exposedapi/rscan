package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The "the scan did not enter the site" warning in the web UI (app.js diagEntry) has to use the
// same criterion as the command-line report (report.Warning):
//   - when not one normal page came back among the responses fetched (all off-site redirects /
//     blocked / failed), the warning appears whatever the page and endpoint counts are;
//   - a scan that was interrupted / truncated by the request budget does not say "API-only host";
//   - 401 / 403 point at the session state and at bot protection;
//   - with 0 pages, off-site seeds do not drown out a real connection failure;
//   - a full shape table has to say the shape count is a lower bound.

const diagVerdictHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('cannot find esc');
const a = app.indexOf('// ---------- crawl ledger (summary.diagnostics) ----------');
const b = app.indexOf('function renderCover(live) {');
if (a < 0 || b < a) throw new Error('cannot find the ledger render function');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' },
  document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + escMatch[0] + '\n' + app.slice(a, b) + '\n' + ` + "`" + `
const stubs = (n) => [{ bucket: '3xx_outscope', count: n }];
const entry302 = [{ url: 'https://t.example/?lang=en', status: 302, redirect_host: 'idp.example.net' }];
const cases = {
  // the entry carries a query string and 302s off-site: 1 page / 1 endpoint
  stub_with_endpoint: { pages: 1, endpoints: 1, diagnostics: { entry: entry302, fetch: { attempts: 1, status: stubs(1) } } },
  // a batch of pages that are all off-site stubs
  many_stubs: { pages: 6, endpoints: 3, diagnostics: { entry: entry302, fetch: { attempts: 6, status: stubs(6) } } },
  // control: there is one normal page
  mixed: { pages: 6, endpoints: 3, diagnostics: { entry: entry302, fetch: { attempts: 6, status: [{ bucket: '2xx_html', count: 1 }, { bucket: '3xx_outscope', count: 5 }] } } },
  // control: all 404s (responses from the site) do not count as never getting inside
  all_404: { pages: 6, endpoints: 3, diagnostics: { fetch: { attempts: 6, status: [{ bucket: '404', count: 6 }] } } },
  // control: the ledger is missing / an old record
  no_diag: { pages: 6, endpoints: 3 },
  // all failed
  all_failed: { pages: 2, endpoints: 1, diagnostics: { fetch: { attempts: 4, failures: 4, errors: [{ class: 'refused', count: 4 }] } } },
  stopped: { pages: 1, endpoints: 0, diagnostics: { entry: [{ url: 'https://t.example/', status: 200 }], crawl: { leftover_at_stop: 18 } } },
  budget: { pages: 1, endpoints: 0, coverage: { budget_exhausted: true }, diagnostics: { entry: [{ url: 'https://t.example/', status: 200 }] } },
  stopped_but_redirected: { pages: 1, endpoints: 0, diagnostics: { entry: entry302, fetch: { attempts: 1, status: stubs(1) }, crawl: { leftover_at_stop: 18 } } },
  plain_entry_only: { pages: 1, endpoints: 0, diagnostics: { entry: [{ url: 'https://t.example/', status: 200 }] } },
  auth_403: { pages: 1, endpoints: 0, diagnostics: { entry: [{ url: 'https://t.example/', status: 403 }] } },
  err_404: { pages: 1, endpoints: 0, diagnostics: { entry: [{ url: 'https://t.example/', status: 404 }] } },
  zero_refused_with_skipped: { pages: 0, diagnostics: {
    entry: [{ url: 'http://127.0.0.1:1/', error_class: 'refused' }, { url: 'http://x.example/', error_class: 'skipped_scope' }],
    fetch: { attempts: 2, failures: 2, errors: [{ class: 'refused', count: 2, example: 'dial tcp: refused' }] } } },
  zero_all_skipped: { pages: 0, diagnostics: { entry: [{ url: 'http://x.example/', error_class: 'skipped_scope' }] } },
  fold_overflow: { pages: 30, endpoints: 5, diagnostics: { crawl: { sig_folded: 9000, sig_families: 4096, fold_overflow: 7, top_folds: [{ shape: 's', count: 9, example: 'e' }] } } },
  fold_plain: { pages: 30, endpoints: 5, diagnostics: { crawl: { sig_folded: 9, sig_families: 2 } } },
};
for (const [k, v] of Object.entries(cases)) out[k + '_en'] = diagHtml(v);
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`

func TestDiagnosticsEntryVerdictsMatchCommandLine(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI rendering test")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(diagVerdictHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harness)
	uiDir, _ := filepath.Abs("ui")
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	res := map[string]string{}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the harness output is not JSON: %v\n%s", err, out)
	}
	has := func(key string, subs ...string) {
		t.Helper()
		for _, s := range subs {
			if !strings.Contains(res[key], s) {
				t.Errorf("%s is missing %q:\n%s", key, s, res[key])
			}
		}
	}
	lacks := func(key string, subs ...string) {
		t.Helper()
		for _, s := range subs {
			if strings.Contains(res[key], s) {
				t.Errorf("%s should not contain %q:\n%s", key, s, res[key])
			}
		}
	}

	warn := `class="dg-warn"`
	// No normal page: whatever the page and endpoint counts, this is a prominent warning.
	has("stub_with_endpoint_en", warn, "idp.example.net")
	has("many_stubs_en", warn, "idp.example.net", "6")
	has("all_failed_en", warn)
	lacks("many_stubs_en", "dg_unusable") // must not leak the key name
	// control: a normal page is there / a 404 response from the site / no ledger -- no prominent
	// warning, the same as before the change.
	lacks("mixed_en", warn)
	lacks("all_404_en", warn)
	if res["no_diag_en"] != "" {
		t.Errorf("an old record with no ledger draws nothing: %q", res["no_diag_en"])
	}
	// Interrupted / truncated by the budget: say interrupted / budget, do not say API-only host.
	has("stopped_en", warn, "18")
	has("budget_en", warn)
	// The entry's own landing is more fundamental: mention the redirect first.
	has("stopped_but_redirected_en", "idp.example.net")
	has("plain_entry_only_en", warn)
	has("auth_403_en", warn, "403")
	has("err_404_en", warn, "404")
	// The explanation for a full shape table.
	has("fold_overflow_en", "4,096", "7")
	// The actual copy.
	has("stopped_en", "stopped")
	lacks("stopped_en", "API-only")
	has("budget_en", "budget")
	lacks("budget_en", "API-only")
	has("plain_entry_only_en", "API-only")
	has("auth_403_en", "cookie", "WAF")
	lacks("err_404_en", "WAF")
	has("fold_overflow_en", "shape table is full")
	lacks("fold_plain_en", "shape table is full")
	has("zero_refused_with_skipped_en", "connection refused")
	lacks("zero_refused_with_skipped_en", "no request was sent")
	has("zero_all_skipped_en", "no request was sent")
}
