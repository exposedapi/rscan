package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 覆盖面板要认出"按主机停掉的查询串探测", 两种语言都要有文案, 主机名原样带出 (转义在渲染处做)。
func TestCoveragePanelKnowsQueryProbeOff(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面测试")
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
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("输出不是 JSON: %v\n%s", err, out)
	}
	if res["seen"] != true {
		t.Error("只有 query_probe_off_count 时 coverageOf 也该返回非空 (否则面板不会出现)")
	}
	if res["none"] != true {
		t.Error("没有任何截断时 coverageOf 必须仍返回空")
	}
	for _, lang := range []string{"zh", "en"} {
		s, _ := res["text_"+lang].(string)
		if !strings.Contains(s, "noisy.example.com") || !strings.Contains(s, "3") || strings.Contains(s, "cv_qp_off") {
			t.Errorf("%s: 文案应带出主机名和个数, 且不能露出键名: %q", lang, s)
		}
	}
}

const qpUIHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const a = app.indexOf('function coverageOf(s, caps) {');
const b = app.indexOf('// suggest 给出建议调整的参数');
if (a < 0 || b < a) throw new Error('找不到 coverageOf');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'zh-CN' },
  document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + app.slice(a, b) + '\n' + ` + "`" + `
out.seen = !!coverageOf({ summary: { coverage: { query_probe_off_count: 3, query_probe_off_hosts: ['noisy.example.com'] } } }, new Set());
out.none = coverageOf({ summary: { coverage: {} } }, new Set()) === null;
setLang('zh'); out.text_zh = t('cv_qp_off', 3, 'noisy.example.com');
setLang('en'); out.text_en = t('cv_qp_off', 3, 'noisy.example.com');
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`
