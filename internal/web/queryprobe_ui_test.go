package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The coverage panel has to recognise "the query string probe switched off per host"; the panel
// must have copy for it, and the host name is carried through verbatim (escaping is done where it
// is rendered).
func TestCoveragePanelKnowsQueryProbeOff(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node, skipping the UI test")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "h.js")
	if err := os.WriteFile(harness, []byte(qpUIHarness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harness)
	uiDir, _ := filepath.Abs("ui")
	cmd.Env = append(os.Environ(), "UI_DIR="+uiDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running node failed: %v\n%s", err, out)
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("the output is not JSON: %v\n%s", err, out)
	}
	if res["seen"] != true {
		t.Error("coverageOf should return non-empty even when only query_probe_off_count is set (otherwise the panel does not appear)")
	}
	if res["none"] != true {
		t.Error("coverageOf must still return empty when there is no truncation at all")
	}
	s, _ := res["text_en"].(string)
	if !strings.Contains(s, "noisy.example.com") || !strings.Contains(s, "3") || strings.Contains(s, "cv_qp_off") {
		t.Errorf("the copy should carry the host name and the count, and must not leak the key name: %q", s)
	}
}

const qpUIHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const a = app.indexOf('function coverageOf(s, caps) {');
const b = app.indexOf('// suggest returns the parameters to adjust');
if (a < 0 || b < a) throw new Error('cannot find coverageOf');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' },
  document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + app.slice(a, b) + '\n' + ` + "`" + `
out.seen = !!coverageOf({ summary: { coverage: { query_probe_off_count: 3, query_probe_off_hosts: ['noisy.example.com'] } } }, new Set());
out.none = coverageOf({ summary: { coverage: {} } }, new Set()) === null;
out.text_en = t('cv_qp_off', 3, 'noisy.example.com');
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`
