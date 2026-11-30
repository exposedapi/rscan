package web

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 覆盖面板里的限速说明 (RL1L): 在 node 里跑完整的 app.js (DOM 换成桩), 用不可信的主机名真正渲染 renderCover。
// 要点: 主机名在渲染处被转义; 没有探测因此无法判断时标题是中性的, 不声称「有内容没能取到」;
// 偶发的限速 (不写进留档) 面板不出声; 建议是反方向的 (降速率和并发)。

func rlRenderCoverHTML(t *testing.T, cov string) map[string]string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面渲染测试")
	}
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

func TestCoveragePanelRateLimitHostileHostAndTitles(t *testing.T) {
	const evil = `<img src=x onerror=alert(1)>.example.com`
	withLoss := `{"rate_limited_requests":400,"rate_limit_sustained":true,"probes_inconclusive":30,"aux_inconclusive":2,"rate_limited_pages":366,` +
		`"passive_rate_limited":35,"rate_limited_hosts":[{"host":"` + evil + `","count":366,"requests":516,"retry_after_s":60}]}`
	res := rlRenderCoverHTML(t, withLoss)
	for _, lang := range []string{"zh", "en"} {
		html := res[lang]
		if html == "" {
			t.Fatalf("%s: 没有渲染出内容", lang)
		}
		if strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert(1)>") {
			t.Errorf("%s: 主机名没有被转义, 面板里出现了可执行的标签:\n%s", lang, html)
		}
		if !strings.Contains(html, "&lt;img") {
			t.Errorf("%s: 转义后的主机名应出现在面板里:\n%s", lang, html)
		}
		if strings.Contains(html, "undefined") || strings.Contains(html, "NaN") || strings.Contains(html, "cv_rl") {
			t.Errorf("%s: 面板里有 undefined / NaN / 露出的键名:\n%s", lang, html)
		}
	}
	zh, en := res["zh"], res["en"]
	for _, want := range []string{"目标在限速（HTTP 429）：400 个请求被拒", "占 ", "70%", "30 个探测点因此无法判断（不是「没有回显」）", "2 次辅助探测",
		"366 个页面抓取被拒", "页数额度", "历史归档查询被限速 35 次", "最长等待 60 秒", "3 以内", "2~4", "放行扫描来源 IP"} {
		if !strings.Contains(zh, want) {
			t.Errorf("中文面板里应有 %q:\n%s", want, zh)
		}
	}
	for _, want := range []string{"The target is rate limiting (HTTP 429): 400 requests were refused", "70%", "30 probe points are inconclusive", `not &quot;no reflection&quot;`,
		"2 auxiliary probes", "366 page fetches were refused", "page quota", "archive queries were rate limited 35 times", "up to 60 s", "3 or less", "2-4", "allow-list the scan source IP"} {
		if !strings.Contains(en, want) {
			t.Errorf("英文面板里应有 %q:\n%s", want, en)
		}
	}
	// 有探测因此无法判断: 确实有东西没看到, 标题用「有内容没能取到」。
	if !strings.Contains(zh, "有内容没能取到") || !strings.Contains(en, "Some content could not be fetched") {
		t.Errorf("有无法判断的探测时标题应说有内容没能取到:\nzh=%s\nen=%s", zh, en)
	}
	// 建议: 降速率和并发 (反方向), 按钮在; 代价的说法是「降得越低越慢」, 不是「调得越大越耗」。
	if !strings.Contains(zh, "降得越低，扫描越慢") || strings.Contains(zh, "调得越大") || !strings.Contains(en, "Lower values make the scan slower") || strings.Contains(en, "Larger values") {
		t.Errorf("降速建议的代价说法不对:\nzh=%s\nen=%s", zh, en)
	}
	if !strings.Contains(zh, "每秒请求数") && !strings.Contains(zh, "速率") {
		t.Errorf("应给出降速建议:\n%s", zh)
	}
	if !strings.Contains(zh, `id="cvGo"`) {
		t.Errorf("应有「按建议填好参数」的按钮:\n%s", zh)
	}

	// 只有持续限速、没有任何探测因此无法判断: 中性标题, 不声称丢了东西 (审查者指出过的问题)。
	neutral := rlRenderCoverHTML(t, `{"rate_limited_requests":50,"rate_limit_sustained":true,"rate_limited_hosts":[{"host":"a.example","count":50,"requests":300}]}`)
	for lang, bad := range map[string][]string{"zh": {"有内容没能取到", "撞到上限", "被上限截断"}, "en": {"Some content could not be fetched", "hit a limit"}} {
		html := neutral[lang]
		for _, b := range bad {
			if strings.Contains(html, b) {
				t.Errorf("%s: 没有探测丢失时标题不该声称丢了东西 (%q):\n%s", lang, b, html)
			}
		}
	}
	if !strings.Contains(neutral["zh"], "目标在限速（HTTP 429）") || !strings.Contains(neutral["en"], "The target is rate limiting (HTTP 429)") {
		t.Errorf("中性标题应点明限速:\nzh=%s\nen=%s", neutral["zh"], neutral["en"])
	}
	if !strings.Contains(neutral["zh"], "没有探测点因此无法判断") {
		t.Errorf("中性副标题应说明没有探测点无法判断:\n%s", neutral["zh"])
	}

	// 同时有页面被拒: 副标题交代它们没取到真实内容。
	withPages := rlRenderCoverHTML(t, `{"rate_limited_requests":50,"rate_limit_sustained":true,"rate_limited_pages":40,"rate_limited_hosts":[{"host":"a.example","count":50,"requests":300}]}`)
	if !strings.Contains(withPages["zh"], "被拒的页面抓取没有取到真实内容") || !strings.Contains(withPages["en"], "Refused page fetches returned no real content") {
		t.Errorf("副标题应交代被拒页面没取到真实内容")
	}
}

// 对照: 没有限速痕迹 (只有一个无关的上限撞顶), 或只有偶发的限速计数 (引擎不会把它写进留档) 时, 面板里一个字都不提限速。
func TestCoveragePanelSilentWithoutRateLimit(t *testing.T) {
	for name, cov := range map[string]string{
		"无关上限":        `{"pages_capped":5}`,
		"带着总数但不算持续限速": `{"pages_capped":5,"rate_limited_requests":3,"rate_limited_hosts":[{"host":"a.example","count":3,"requests":900}]}`,
	} {
		res := rlRenderCoverHTML(t, cov)
		for _, lang := range []string{"zh", "en"} {
			h := res[lang]
			if strings.Contains(h, "限速") || strings.Contains(strings.ToLower(h), "rate limit") {
				t.Errorf("%s/%s: 没有限速时面板不该提限速:\n%s", name, lang, h)
			}
			if strings.Contains(h, `id="cvGo"`) && strings.Contains(h, "→ <b>3</b>") {
				t.Errorf("%s/%s: 不该给降速建议", name, lang)
			}
		}
	}
	// 单独的偶发限速计数不会让面板出现 (coverageOf 返回空 → 没有 cover 块)。
	res := rlRenderCoverHTML(t, `{"rate_limited_requests":3,"rate_limited_hosts":[{"host":"a.example","count":3,"requests":900}]}`)
	for _, lang := range []string{"zh", "en"} {
		if strings.Contains(res[lang], `class="cover"`) {
			t.Errorf("%s: 只有偶发的限速计数时不该出现覆盖提示", lang)
		}
	}
}

// 畸形的留档 (类型不对、缺字段、负数) 不会让面板崩, 也不出现 NaN。
func TestCoveragePanelRateLimitMalformedInput(t *testing.T) {
	for _, cov := range []string{
		`{"probes_inconclusive":"x","rate_limited_hosts":[null,5,"z",{"host":null,"count":"a"}]}`,
		`{"aux_inconclusive":3,"rate_limited_requests":-4,"rate_limited_hosts":"nope"}`,
		`{"rate_limit_sustained":true}`,
		`{"probes_inconclusive":2,"rate_limited_hosts":[{"host":"h","count":0,"requests":0}]}`,
	} {
		res := rlRenderCoverHTML(t, cov)
		for _, lang := range []string{"zh", "en"} {
			h := res[lang]
			if strings.Contains(h, "NaN") || strings.Contains(h, "undefined") || strings.Contains(h, "Infinity") {
				t.Errorf("%s: 畸形输入下面板出现 NaN/undefined: %s\n%s", lang, cov, h)
			}
		}
	}
}

// 进度里的结论文字: 英文界面把「无法判断 (被限速)」等译出来 (后端推来的是中文); 中文界面原样。
func TestProgressResultsAreTranslated(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("没有 node, 跳过界面测试")
	}
	uiDir, _ := filepath.Abs("ui")
	script := `
const fs = require('fs'), path = require('path'), vm = require('vm');
const src = fs.readFileSync(path.join(process.argv[2], 'i18n.js'), 'utf8');
const ctx = { localStorage: { getItem() { return null; }, setItem() {} }, navigator: { language: 'en' }, document: { documentElement: {} }, out: {} };
vm.createContext(ctx);
vm.runInContext(src + '\n' + "setLang('en'); out.en = [tResult('无法判断 (被限速)'), tResult('已投放 b1x (目标限速, 可能未送达)'), tResult('目标在限速 (HTTP 429), 被拒'), tResult('状态 429, 0 条链接, 0 个参数 (目标在限速, 这页没取到真实内容)'), tResult('无回显')]; setLang('zh'); out.zh = tResult('无法判断 (被限速)');", ctx);
process.stdout.write(JSON.stringify(ctx.out));`
	out, err := exec.Command(node, "-e", script, "x", uiDir).CombinedOutput()
	if err != nil {
		t.Fatalf("node 执行失败: %v\n%s", err, out)
	}
	var res struct {
		En []string `json:"en"`
		Zh string   `json:"zh"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("输出不是 JSON: %v\n%s", err, out)
	}
	want := []string{"inconclusive (rate limited)", "已投放 b1x (target rate limited, may not have arrived)", "target rate limiting (HTTP 429), refused",
		"status 429, 0 links, 0 params (target rate limiting, no real content)", "no reflection"}
	for i := range want {
		if i >= len(res.En) || res.En[i] != want[i] {
			t.Errorf("英文译文 #%d = %q, 应为 %q", i, res.En, want[i])
		}
	}
	if res.Zh != "无法判断 (被限速)" {
		t.Errorf("中文界面应原样: %q", res.Zh)
	}
}
