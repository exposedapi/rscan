package web

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 网页版界面里"扫描没能进入站点"的提示 (app.js diagEntry) 要和命令行报告 (report.Warning) 同一个判据:
//   - 抓到的响应里一个正常页面都没有 (全是站外跳转 / 被拦 / 失败) 时, 页数和端点数多少都要提示;
//   - 被中断 / 请求预算截断的扫描不说"纯接口主机";
//   - 401 / 403 提示登录态和机器人防护;
//   - 0 页时, 站外种子不盖过真实的连接失败;
//   - 形状表满了要说明类数是下限。

const diagVerdictHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('找不到 esc');
const a = app.indexOf('// ---------- 抓取账目 (summary.diagnostics) ----------');
const b = app.indexOf('function renderCover(live) {');
if (a < 0 || b < a) throw new Error('找不到账目渲染函数');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'zh-CN' },
  document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + escMatch[0] + '\n' + app.slice(a, b) + '\n' + ` + "`" + `
const stubs = (n) => [{ bucket: '3xx_outscope', count: n }];
const entry302 = [{ url: 'https://t.example/?lang=en', status: 302, redirect_host: 'idp.example.net' }];
const cases = {
  // 入口带查询串 302 到站外: 页面 1 / 端点 1
  stub_with_endpoint: { pages: 1, endpoints: 1, diagnostics: { entry: entry302, fetch: { attempts: 1, status: stubs(1) } } },
  // 一批页面全是站外存根
  many_stubs: { pages: 6, endpoints: 3, diagnostics: { entry: entry302, fetch: { attempts: 6, status: stubs(6) } } },
  // 对照: 有一个正常页面
  mixed: { pages: 6, endpoints: 3, diagnostics: { entry: entry302, fetch: { attempts: 6, status: [{ bucket: '2xx_html', count: 1 }, { bucket: '3xx_outscope', count: 5 }] } } },
  // 对照: 全是 404 (站点的响应) 不算没进站点
  all_404: { pages: 6, endpoints: 3, diagnostics: { fetch: { attempts: 6, status: [{ bucket: '404', count: 6 }] } } },
  // 对照: 账目缺失 / 老记录
  no_diag: { pages: 6, endpoints: 3 },
  // 全是失败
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
for (const lang of ['zh', 'en']) {
  setLang(lang);
  for (const [k, v] of Object.entries(cases)) out[k + '_' + lang] = diagHtml(v);
}
` + "`" + `, ctx);
process.stdout.write(JSON.stringify(ctx.out));
`

func TestDiagnosticsEntryVerdictsMatchCommandLine(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面渲染测试")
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
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	res := map[string]string{}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("harness 输出不是 JSON: %v\n%s", err, out)
	}
	has := func(key string, subs ...string) {
		t.Helper()
		for _, s := range subs {
			if !strings.Contains(res[key], s) {
				t.Errorf("%s 里缺 %q:\n%s", key, s, res[key])
			}
		}
	}
	lacks := func(key string, subs ...string) {
		t.Helper()
		for _, s := range subs {
			if strings.Contains(res[key], s) {
				t.Errorf("%s 里不该有 %q:\n%s", key, s, res[key])
			}
		}
	}

	for _, lang := range []string{"zh", "en"} {
		warn := `class="dg-warn"`
		// 没有正常页面: 无论页数和端点数, 都是醒目提示。
		has("stub_with_endpoint_"+lang, warn, "idp.example.net")
		has("many_stubs_"+lang, warn, "idp.example.net", "6")
		has("all_failed_"+lang, warn)
		lacks("many_stubs_"+lang, "dg_unusable") // 不能露出键名
		// 对照: 有正常页面 / 站点的 404 响应 / 没有账目 —— 没有醒目提示, 与改动前一样。
		lacks("mixed_"+lang, warn)
		lacks("all_404_"+lang, warn)
		if res["no_diag_"+lang] != "" {
			t.Errorf("%s: 没有账目的老记录什么都不画: %q", lang, res["no_diag_"+lang])
		}
		// 被中断 / 预算截断: 说中断 / 预算, 不说纯接口主机。
		has("stopped_"+lang, warn, "18")
		has("budget_"+lang, warn)
		// 入口自己的落点更根本: 先说跳走。
		has("stopped_but_redirected_"+lang, "idp.example.net")
		has("plain_entry_only_"+lang, warn)
		has("auth_403_"+lang, warn, "403")
		has("err_404_"+lang, warn, "404")
		// 形状表满了的说明。
		has("fold_overflow_"+lang, "4,096", "7")
	}
	// 具体文案 (中文)。
	has("stopped_zh", "中断")
	lacks("stopped_zh", "纯接口主机")
	has("budget_zh", "请求预算")
	lacks("budget_zh", "纯接口主机")
	has("plain_entry_only_zh", "纯接口主机")
	has("auth_403_zh", "Cookie", "机器人防护")
	lacks("err_404_zh", "机器人防护")
	has("fold_overflow_zh", "形状表已满")
	lacks("fold_plain_zh", "形状表已满")
	has("zero_refused_with_skipped_zh", "连接被拒绝")
	lacks("zero_refused_with_skipped_zh", "一个请求都没发")
	has("zero_all_skipped_zh", "一个请求都没发")
	// 英文。
	has("stopped_en", "stopped")
	lacks("stopped_en", "API-only")
	has("budget_en", "budget")
	has("auth_403_en", "cookie", "WAF")
	has("fold_overflow_en", "shape table is full")
	lacks("fold_plain_en", "shape table is full")
	has("zero_refused_with_skipped_en", "connection refused")
	lacks("zero_refused_with_skipped_en", "no request was sent")
}
