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

// 网页版的历史记录一律带完整账目 (命令行 JSON 里它只在退化的扫描里才有),
// 这样没有任何上限撞顶时界面也能说清楚"发现的地址为什么没抓"。
func TestFinishKeepsFullDiagnosticsInHistory(t *testing.T) {
	s := newDiagScan()
	res := &engine.Result{
		Report:      report.Build(nil, time.Now(), nil, report.Summary{Pages: 20, Endpoints: 9}), // 正常多页扫描: 报告里没有账目
		Diagnostics: sampleDiagnostics(),
	}
	if res.Report.Summary.Diagnostics != nil {
		t.Fatal("前提不成立: 报告里不该有账目")
	}
	s.finish(res, nil, false)
	if s.Summary == nil || s.Summary.Diagnostics == nil || s.Summary.Diagnostics.Crawl.SigFolded != 37 {
		t.Fatalf("历史记录应当带完整账目: %+v", s.Summary)
	}
	if s.Summary.Coverage == nil || s.Summary.Coverage.Any() {
		t.Errorf("账目不影响 coverage 的补零逻辑: %+v", s.Summary.Coverage)
	}
	// 引擎结果自己的报告没被改动 (命令行 JSON 不受影响)。
	if res.Report.Summary.Diagnostics != nil {
		t.Error("finish 不该改动引擎的报告")
	}

	// 对照: 引擎没给账目 (nil) 时照旧, 不 panic。
	s2 := newDiagScan()
	s2.finish(&engine.Result{Report: report.Build(nil, time.Now(), nil, report.Summary{Pages: 3})}, nil, false)
	if s2.Summary == nil || s2.Summary.Diagnostics != nil {
		t.Errorf("没有账目时记录里也不该有: %+v", s2.Summary)
	}
}

// 老历史文件 (没有 diagnostics) 读得进来, 新记录写出再读回来一致。
func TestHistoryRoundTripWithDiagnostics(t *testing.T) {
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com"},"summary":{"requests":10,"pages":2,"endpoints":1,"injection_points":1,
	  "reflected_points":0,"protected_points":0,"payloads_sent":0,"browser_checks":0,"blocked_requests":0,
	  "by_severity":{},"by_kind":{},"by_confidence":{},"coverage":{}}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil || s.Summary == nil || s.Summary.Diagnostics != nil {
		t.Fatalf("老记录读取失败: %v %+v", err, s.Summary)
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
		t.Errorf("往返失败: %v %+v", err, back.Summary)
	}
}

// 列表接口不带账目 (几 KB × 几十上百条会让每次打开列表多传几百 KB), 详情接口带。
func TestListSummaryOmitsDiagnostics(t *testing.T) {
	full := &report.Summary{Pages: 4, Coverage: &report.Coverage{PagesCapped: 2}, Diagnostics: sampleDiagnostics()}
	got := listSummary(full)
	if got.Diagnostics != nil || got.Pages != 4 || got.Coverage == nil || got.Coverage.PagesCapped != 2 {
		t.Errorf("列表摘要应当去掉账目、保留其他: %+v", got)
	}
	if full.Diagnostics == nil {
		t.Error("不能改动原记录")
	}
	if listSummary(nil) != nil {
		t.Error("nil 应当原样返回")
	}
	plain := &report.Summary{Pages: 1}
	if listSummary(plain) != plain {
		t.Error("没有账目时应当原样返回同一个指针 (不多分配)")
	}
}

// 界面渲染账目: 用 node 真跑一遍 app.js 里的渲染函数 (没有 node 就跳过)。
// 重点是转义: 主机名、地址、错误文本都来自被扫描的站点, 当不可信输入。
func TestDiagnosticsPanelRendersAndEscapes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面渲染测试")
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
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatalf("harness 输出不是 JSON: %v\n%s", err, out)
	}
	res := map[string]string{}
	for k, v := range raw {
		var str string
		if json.Unmarshal(v, &str) == nil {
			res[k] = str
		}
	}

	// 两种语言的词典键必须一模一样 (缺一条就会在那种语言下直接显示成键名);
	// 账目用到的动态键 (失败原因的名字) 也都要有。
	var zhKeys, enKeys []string
	_ = json.Unmarshal(raw["zh_keys"], &zhKeys)
	_ = json.Unmarshal(raw["en_keys"], &enKeys)
	if len(zhKeys) < 100 {
		t.Fatalf("只读出 %d 个中文键, harness 多半失效了", len(zhKeys))
	}
	zhSet, enSet := map[string]bool{}, map[string]bool{}
	for _, k := range zhKeys {
		zhSet[k] = true
	}
	for _, k := range enKeys {
		enSet[k] = true
	}
	for k := range zhSet {
		if !enSet[k] {
			t.Errorf("英文词典缺 %q", k)
		}
	}
	for k := range enSet {
		if !zhSet[k] {
			t.Errorf("中文词典缺 %q", k)
		}
	}
	for _, c := range []string{"dns", "refused", "reset", "timeout", "tls", "budget", "skipped_scope", "skipped_dangerous", "other"} {
		if !zhSet["dg_c_"+c] || !enSet["dg_c_"+c] {
			t.Errorf("账目的失败原因名 dg_c_%s 两种语言都要有", c)
		}
	}

	evil := []string{"<img", "<script", "</script"} // 转义后 onerror=alert(1) 只是一段文本, 没有 < 就不是标签
	for _, lang := range []string{"zh", "en"} {
		hostile := res["hostile_"+lang]
		if hostile == "" {
			t.Fatalf("%s: 恶意数据渲染出来是空的", lang)
		}
		for _, bad := range evil {
			if strings.Contains(hostile, bad) {
				t.Errorf("%s: 输出里有未转义的 %q:\n%s", lang, bad, hostile)
			}
		}
		if !strings.Contains(hostile, "&lt;img") || !strings.Contains(hostile, "&lt;script") {
			t.Errorf("%s: 恶意内容应当被转义显示:\n%s", lang, hostile)
		}
		// 入口被跳走: 醒目提示 (始终展开) + 账目折叠块
		if !strings.Contains(hostile, `class="dg-warn"`) || !strings.Contains(hostile, `<details class="dg" open>`) {
			t.Errorf("%s: 入口没进站点时应当有醒目提示且账目默认展开:\n%s", lang, hostile)
		}
		// 正常多页扫描: 只有折叠的账目块, 没有醒目提示
		normal := res["normal_"+lang]
		if strings.Contains(normal, "dg-warn") || !strings.Contains(normal, `<details class="dg">`) || strings.Contains(normal, " open") {
			t.Errorf("%s: 正常扫描应当只有折叠的账目块:\n%s", lang, normal)
		}
	}
	if !strings.Contains(res["hostile_zh"], "超出作用域") || !strings.Contains(res["hostile_en"], "out of scope") {
		t.Error("两种语言的入口提示文案不对")
	}
	if res["old_record"] != "" || res["empty_diag"] != "" {
		t.Errorf("老记录 / 空账目应当什么都不画: old=%q empty=%q", res["old_record"], res["empty_diag"])
	}
	// 账目字段类型全是错的 (数字、字符串、数组、null): 不能抛异常, 也不画账目块
	// (只抓到 1 页时入口提示仍然该有, 它只看 pages / endpoints)。
	if res["garbage"] == "" || strings.Contains(res["garbage"], "<details") {
		t.Errorf("乱数据应当只剩入口提示、没有账目块: %q", res["garbage"])
	}
	if !strings.Contains(res["zero_pages"], "refused") && !strings.Contains(res["zero_pages"], "连接被拒绝") && !strings.Contains(res["zero_pages_en"], "connection refused") {
		t.Errorf("0 页时应当点名主要失败原因: %q / %q", res["zero_pages"], res["zero_pages_en"])
	}
	// 未知的失败原因字符串不能让界面显示键名
	if strings.Contains(res["unknown_class"], "dg_c_") {
		t.Errorf("未知失败原因不该露出键名: %q", res["unknown_class"])
	}
}

const diagHarness = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');

const escMatch = app.match(/const esc = \(s\) =>[\s\S]*?\[c\]\)\);/);
if (!escMatch) throw new Error('找不到 esc');
const a = app.indexOf('// ---------- 抓取账目 (summary.diagnostics) ----------');
const b = app.indexOf('function renderCover(live) {');
if (a < 0 || b < a) throw new Error('找不到账目渲染函数');
const region = app.slice(a, b);

const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'zh-CN' },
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
for (const lang of ['zh', 'en']) {
  setLang(lang);
  out['hostile_' + lang] = diagHtml(hostile);
  out['normal_' + lang] = diagHtml(normal);
}
setLang('zh');
out.old_record = diagHtml({ pages: 5, endpoints: 2 });
out.empty_diag = diagHtml({ pages: 5, diagnostics: {} });
out.garbage = diagHtml({ pages: 1, diagnostics: { entry: 5, fetch: 'x', crawl: [], render: null } });
out.zero_pages = diagHtml({ pages: 0, diagnostics: { fetch: { attempts: 3, failures: 3, errors: [{ class: 'refused', count: 3, example: 'dial tcp: refused' }] } } });
setLang('en');
out.zero_pages_en = diagHtml({ pages: 0, diagnostics: { fetch: { attempts: 3, failures: 3, errors: [{ class: 'refused', count: 3, example: 'dial tcp: refused' }] } } });
out.unknown_class = diagHtml({ pages: 0, diagnostics: { fetch: { attempts: 1, failures: 1, errors: [{ class: 'zzz', count: 1 }] } } });
` + "`" + `, ctx);
ctx.out.zh_keys = vm.runInContext('Object.keys(DICT.zh)', ctx);
ctx.out.en_keys = vm.runInContext('Object.keys(DICT.en)', ctx);
process.stdout.write(JSON.stringify(ctx.out));
`
