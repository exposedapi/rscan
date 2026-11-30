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

// 合并后的交叉测试 (V10a): 覆盖面板同时认得两个补丁各自的字段 —— 按主机停掉的查询串探测 (RL2F)、
// 可调上限的建议 (RL3F)。两者都改了 coverageOf 的 any 和 renderCover, 合并错一处就会有一个补丁的提示不再出现。

const mergedHostileHost = "<img src=x onerror=alert(1)>.example.com"

func nodeOrSkip(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面渲染测试")
	}
	return node
}

// renderCoverBoth 在 node 里跑完整的 app.js, 用 cov 渲染覆盖面板, 返回 zh / en 两份 HTML。
func renderCoverBoth(t *testing.T, node, cov string) map[string]string {
	t.Helper()
	uiDir, _ := filepath.Abs("ui")
	harness, _ := filepath.Abs(filepath.Join("testdata", "render_cover_harness.js"))
	out, err := exec.Command(node, harness, uiDir, cov).CombinedOutput()
	if err != nil {
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	var res map[string]string
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("harness 输出不是 JSON: %v\n%s", err, out)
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

// 两个补丁的字段一起出现: 面板里两类提示都在, 恶意主机名一律转义, 没有 undefined / NaN / 露出的键名。
func TestMergedCoveragePanelRendersBothTogether(t *testing.T) {
	node := nodeOrSkip(t)
	cov := mustJSON(t, map[string]any{
		// 既有: 深挖配额和 robots/sitemap 被挡 (RL3F 的建议依附在它们上)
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
	marks := map[string][]string{
		"zh": {
			"DOM 的查询串探测",                    // RL2F (cv_qp_off)
			"noisy.example.com",             // RL2F 名单
			"全局配额现为 60",                     // RL3F cv_deep_adv
			"每主机份额现为 30",                    // RL3F cv_deep_adv
			"采纳上限现为 500",                    // RL3F cv_wk_adv
			"每主机现为 15",                      // RL3F cv_wkh_adv
			"合计现为 300",                      // RL3F cv_wkh_adv
			"<b>深挖配额·全局</b> 60 → <b>71</b>", // RL3F curShown: 当前值取引擎留档的生效值, 不是『自动』
			`id="cvGo"`,
		},
		"en": {
			"DOM query-string probe",
			"noisy.example.com",
			"global quota is 60",
			"per-host share is 30",
			"the adoption cap is 500",
			"per-host cap is 15",
			"total cap is 300",
			"<b>Deep-mining quota · global</b> 60 → <b>71</b>",
			`id="cvGo"`,
		},
	}
	for _, lang := range []string{"zh", "en"} {
		html := res[lang]
		if html == "" {
			t.Fatalf("%s: 没有渲染出内容", lang)
		}
		for _, m := range marks[lang] {
			if !strings.Contains(html, m) {
				t.Errorf("%s: 面板里缺 %q:\n%s", lang, m, html)
			}
		}
		if strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert(1)>") {
			t.Errorf("%s: 主机名没有转义, 面板里出现了可执行的标签:\n%s", lang, html)
		}
		if strings.Count(html, "&lt;img") < 2 {
			t.Errorf("%s: 查询串探测主机 / 被丢弃主机的恶意名字都应以转义形式出现, 实际 %d 处:\n%s", lang, strings.Count(html, "&lt;img"), html)
		}
		for _, bad := range []string{"undefined", "NaN", "[object", "cv_", "null"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: 面板里不该出现 %q:\n%s", lang, bad, html)
			}
		}
	}
}

// 每个补丁的字段单独出现时面板也要出现 (coverageOf 的 any 没有漏项); 只有说明性字段时不出现。
func TestMergedCoveragePanelAnyEachAlone(t *testing.T) {
	node := nodeOrSkip(t)
	cases := []struct {
		name string
		cov  string
		want bool
	}{
		{"RL2 总数", `{"query_probe_off_count":1}`, true},
		{"RL2 总数 + 名单", `{"query_probe_off_count":2,"query_probe_off_hosts":["a.example.com","b.example.com"]}`, true},
		{"RL3 只有分账 (它依附的计数没撞顶)", `{"cap_advice":{"deep":{"limit":60,"host_share":30,"need_global":71}}}`, false},
		{"RL3 分账 + 深挖配额被挡", `{"deep_over_quota":5,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_global":5,"need_global":65}}}`, true},
		{"RL3 分账 + robots/sitemap 被挡", `{"well_known_dropped":9,"cap_advice":{"sitemap":{"cap":500,"need":700,"max_effective":2500}}}`, true},
		{"两个一起", `{"query_probe_off_count":1,"deep_over_quota":2,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_global":2,"need_global":62}}}`, true},
		{"空", `{}`, false},
	}
	for _, tc := range cases {
		res := renderCoverBoth(t, node, tc.cov)
		for _, lang := range []string{"zh", "en"} {
			got := strings.Contains(res[lang], `class="cover"`)
			if got != tc.want {
				t.Errorf("%s (%s): 面板出现 = %v, 期望 %v:\n%s", tc.name, lang, got, tc.want, res[lang])
			}
		}
	}
	// 只有 RL2F 的缺口时, 面板只说它自己的话 (不带 RL3F 的建议语); 只有 RL3F 时不带 RL2F 的话。
	qp := renderCoverBoth(t, node, `{"query_probe_off_count":2,"query_probe_off_hosts":["a.example.com"]}`)
	capOnly := renderCoverBoth(t, node, `{"deep_over_quota":5,"cap_advice":{"deep":{"limit":60,"host_share":30,"over_host":5,"need_host":35}}}`)
	if !strings.Contains(qp["zh"], "a.example.com") || strings.Contains(qp["zh"], "每主机份额现为") {
		t.Errorf("RL2F 单独时的提示不对:\n%s", qp["zh"])
	}
	if strings.Contains(capOnly["zh"], "DOM 的查询串探测") || !strings.Contains(capOnly["zh"], "每主机份额现为 30") {
		t.Errorf("RL3F 单独时的提示不对:\n%s", capOnly["zh"])
	}
}

// 深挖全局配额的当前值: 分账里没有生效值时写"自动", 不是 NaN / undefined / 0。
func TestMergedCoveragePanelDeepGlobalShowsAutoWithoutLimit(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{"deep_over_quota":5,"cap_advice":{"deep":{"host_share":30,"over_global":5,"need_global":71}}}`)
	if !strings.Contains(res["zh"], "<b>深挖配额·全局</b> 自动 → <b>71</b>") || !strings.Contains(res["en"], "<b>Deep-mining quota · global</b> auto → <b>71</b>") {
		t.Errorf("没有生效值时当前值应写 自动 / auto:\n%s\n%s", res["zh"], res["en"])
	}
}

// 老记录: 只有 RL3F 依附的计数、没有分账时, 面板指路到高级参数, 不出现 undefined; RL2F 字段缺失不影响它。
func TestMergedCoveragePanelOldRecordsStillRender(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{"deep_over_quota":5,"well_known_dropped":9,"query_probe_off_count":1}`)
	for _, lang := range []string{"zh", "en"} {
		html := res[lang]
		for _, bad := range []string{"undefined", "NaN", "[object", "cv_"} {
			if strings.Contains(html, bad) {
				t.Errorf("%s: 老记录的面板里不该出现 %q:\n%s", lang, bad, html)
			}
		}
	}
	if !strings.Contains(res["zh"], "高级参数") {
		t.Errorf("老记录应指路到高级参数:\n%s", res["zh"])
	}
}

// 没有任何撞顶 / 停用: 面板完全不画 (和合并之前一样)。
func TestMergedCoveragePanelEmptyWhenNothingHappened(t *testing.T) {
	node := nodeOrSkip(t)
	res := renderCoverBoth(t, node, `{}`)
	for _, lang := range []string{"zh", "en"} {
		if strings.Contains(res[lang], `class="cover"`) {
			t.Errorf("%s: 没有任何缺口时不该画覆盖面板:\n%s", lang, res[lang])
		}
	}
}

// 中英文词典键一一对应, 同一份词典里没有重复的键 (后一个会悄悄盖掉前一个——合并两个补丁最容易踩的坑),
// 两个补丁各自加的键都在, 并且界面里直接调用的每个键两种语言都有。
func TestMergedI18nParityNoDuplicatesAndUsedKeys(t *testing.T) {
	node := nodeOrSkip(t)
	dir := t.TempDir()
	harness := filepath.Join(dir, "parity.js")
	const js = `
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.env.UI_DIR;
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'zh-CN' }, document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8'), ctx);
vm.runInContext("out.zh = Object.keys(DICT.zh); out.en = Object.keys(DICT.en);" +
  "out.zhFn = Object.keys(DICT.zh).filter(k => typeof DICT.zh[k] === 'function'); out.enFn = Object.keys(DICT.en).filter(k => typeof DICT.en[k] === 'function');", ctx);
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
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	var d struct {
		Zh, En, ZhFn, EnFn []string
	}
	if err := json.Unmarshal(out, &d); err != nil {
		t.Fatalf("输出不是 JSON: %v\n%s", err, out)
	}
	set := func(xs []string) map[string]bool {
		m := map[string]bool{}
		for _, x := range xs {
			m[x] = true
		}
		return m
	}
	zh, en, zhFn, enFn := set(d.Zh), set(d.En), set(d.ZhFn), set(d.EnFn)
	for k := range zh {
		if !en[k] {
			t.Errorf("英文缺键 %q", k)
		}
		if zhFn[k] != enFn[k] {
			t.Errorf("键 %q 在两种语言里一个是函数一个不是", k)
		}
	}
	for k := range en {
		if !zh[k] {
			t.Errorf("中文缺键 %q", k)
		}
	}
	for _, k := range []string{"cv_qp_off", "cv_deep_adv", "cv_wk_adv", "cv_wkh_adv", "cv_cap_old", "f_auto", "f_deepf", "f_smap", "f_hostn", "f_hostt"} {
		if !zh[k] || !en[k] {
			t.Errorf("词典缺 %q (zh=%v en=%v)", k, zh[k], en[k])
		}
	}
	// 源码里同一个词典块里不能有重复的键。
	src, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	keyRe := regexp.MustCompile(`^    ([A-Za-z_][A-Za-z0-9_]*)\s*:`)
	block := ""
	counts := map[string]map[string]int{"zh": {}, "en": {}}
	for _, ln := range strings.Split(string(src), "\n") {
		switch {
		case strings.HasPrefix(ln, "  zh: {") && block == "":
			block = "zh"
		case strings.HasPrefix(ln, "  en: {") && block == "":
			block = "en"
		case strings.HasPrefix(ln, "  },") || strings.HasPrefix(ln, "};"):
			if block != "" {
				// DICT 的两个块之后别的常量也有 zh/en 块, 只数 DICT 里的 (第一对)。
				if block == "en" {
					block = "done"
				} else {
					block = ""
				}
			}
		default:
			if block == "zh" || block == "en" {
				if m := keyRe.FindStringSubmatch(ln); m != nil {
					counts[block][m[1]]++
				}
			}
		}
	}
	if len(counts["zh"]) < 100 || len(counts["en"]) < 100 {
		t.Fatalf("只解析出 zh=%d en=%d 个键, 解析规则多半失效了", len(counts["zh"]), len(counts["en"]))
	}
	for lang, m := range counts {
		for k, n := range m {
			if n != 1 {
				t.Errorf("%s 词典里键 %q 出现了 %d 次", lang, k, n)
			}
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
		t.Fatalf("只解析出 %d 个键, 解析规则多半失效了", len(used))
	}
	for k := range used {
		if !zh[k] || !en[k] {
			t.Errorf("app.js 用到的 %q 在词典里缺 (zh=%v en=%v)", k, zh[k], en[k])
		}
	}
}
