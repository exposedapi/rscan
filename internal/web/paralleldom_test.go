package web

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// 并行 DOM 开关: 默认关; 勾选了原样传给引擎 (不和 Sequential / NoBrowser 折叠);
// 留档原样记录, "再扫一次"能带上; 老历史文件里没有这一项, 读进来是 false。
func TestParallelDOMRequestWiring(t *testing.T) {
	_, opts, err := buildScanConfig(ScanRequest{Target: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.ParallelDOM {
		t.Fatal("不勾选必须是默认流程")
	}

	for name, req := range map[string]ScanRequest{
		"单独勾选":     {Target: "example.com", ParallelDOM: true},
		"同时抓完再测":   {Target: "example.com", ParallelDOM: true, Sequential: true},
		"同时不启动浏览器": {Target: "example.com", ParallelDOM: true, NoBrowser: true},
	} {
		cfg, o, err := buildScanConfig(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !o.ParallelDOM {
			t.Errorf("%s: 应当原样传给引擎", name)
		}
		if got := effectiveRequest(req, cfg, o); !got.ParallelDOM {
			t.Errorf("%s: 留档应当记下这个开关", name)
		}
	}

	// JSON 往返: 字段名是 parallelDom
	b, _ := json.Marshal(ScanRequest{Target: "a.com", ParallelDOM: true})
	if !strings.Contains(string(b), `"parallelDom":true`) {
		t.Fatalf("字段名不对: %s", b)
	}
	var back ScanRequest
	if err := json.Unmarshal(b, &back); err != nil || !back.ParallelDOM {
		t.Fatalf("往返失败: %v %+v", err, back)
	}

	// 老记录: 没有这个字段
	old := `{"id":"x","target":"a.com","state":"done","started":"2026-09-22T19:04:00Z","findings":[],
	  "opts":{"target":"a.com","depth":3,"maxPages":5000,"maxRequests":60000,"rate":20,"concurrency":10,
	  "noBrowser":false,"sequential":false,"wildcard":false},"summary":{"requests":1,"pages":1}}`
	var s Scan
	if err := json.Unmarshal([]byte(old), &s); err != nil {
		t.Fatalf("老记录读不进来: %v", err)
	}
	if s.Opts.ParallelDOM {
		t.Fatal("老记录读出来应当是 false")
	}
}

// 界面: 开关登记在 FLAG_KEYS 里, 两种语言的标签和提示都有, 默认不勾, DEFAULTS 没被动。
func TestParallelDOMUIWiring(t *testing.T) {
	appB, err := os.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appB)
	m := regexp.MustCompile(`const FLAG_KEYS = \[([^\]]*)\]`).FindStringSubmatch(app)
	if m == nil || !strings.Contains(m[1], "'parallelDom'") {
		t.Fatalf("FLAG_KEYS 里没有 parallelDom: %v", m)
	}
	if !regexp.MustCompile(`parallelDom:\s*'opt_pdom'`).MatchString(app) {
		t.Error("FLAG_LABEL 里没有 parallelDom")
	}
	if !regexp.MustCompile(`FLAG_TIP\s*=\s*\{[^}]*parallelDom:\s*'opt_pdom_tip'`).MatchString(app) {
		t.Error("FLAG_TIP 里没有 parallelDom")
	}
	if !strings.Contains(app, "FLAG_TIP[id]") {
		t.Error("chk() 没有用 FLAG_TIP 加提示")
	}
	// 默认不勾: 草稿里没有它就不会 checked, 且代码里没有任何地方把它预置为 true
	if regexp.MustCompile(`parallelDom\s*:\s*true`).MatchString(app) {
		t.Error("不该预置勾选")
	}
	// 并行 DOM 不许改动任何数值默认值: 决定扫描规模的六项必须还是原样。
	//
	// 这里刻意取整个 DEFAULTS 字面量再逐键核对, 而不是拿一条正则去匹配开头 ——
	// 只锚前缀的写法挡不住"在字面量末尾追加一个重复键": JS 里后写的那个生效,
	// 于是 `..., pagesPerHost: 200, maxPages: 300 }` 能一边骗过前缀匹配一边把默认页数砍到 300。
	// 所以每个键都要求在字面量里**只出现一次**, 且取值正是原来那个。
	{
		at := strings.Index(app, "const DEFAULTS =")
		if at < 0 {
			t.Fatal("找不到 DEFAULTS")
		}
		end := strings.Index(app[at:], "};")
		if end < 0 {
			t.Fatal("DEFAULTS 字面量没有结尾")
		}
		lit := app[at : at+end]
		for k, want := range map[string]string{
			"depth": "3", "maxPages": "5000", "maxRequests": "60000",
			"rate": "20", "concurrency": "10", "pagesPerHost": "200",
		} {
			hits := regexp.MustCompile(`\b`+k+`\s*:\s*(\d+)`).FindAllStringSubmatch(lit, -1)
			if len(hits) != 1 {
				t.Errorf("DEFAULTS 里 %s 出现了 %d 次, 必须恰好一次 (重复键会让后写的那个悄悄生效)", k, len(hits))
				continue
			}
			if hits[0][1] != want {
				t.Errorf("DEFAULTS.%s = %s, 不该被动 (原值 %s)", k, hits[0][1], want)
			}
		}
	}

	dictB, err := os.ReadFile("ui/i18n.js")
	if err != nil {
		t.Fatal(err)
	}
	dict := string(dictB)
	zhAt, enAt := strings.Index(dict, "  zh: {"), strings.Index(dict, "  en: {")
	if zhAt < 0 || enAt < zhAt {
		t.Fatal("找不到 zh / en 词典")
	}
	zh, en := dict[zhAt:enAt], dict[enAt:]
	for _, k := range []string{"opt_pdom", "opt_pdom_tip"} {
		re := regexp.MustCompile(`\b` + k + `\s*:`)
		if !re.MatchString(zh) || !re.MatchString(en) {
			t.Errorf("两种语言都得有 %s", k)
		}
	}
	// 提示要如实说清楚代价和不生效的组合
	if !strings.Contains(zh, "不生效") || !strings.Contains(en, "Ignored together") {
		t.Error("提示里应当说明与顺序模式 / 不启动浏览器同用时不生效")
	}
	// 不许无条件承诺"覆盖不变 / 与默认一致": 测试只证明了"力求一致", 依赖浏览器状态的页面可能不同
	// 分隔符按 \n 找, 所以先把 CRLF 折平: 仓库被 core.autocrlf=true 签出时 (Windows 默认)
	// 原来的写法 j == -1, d[i:i-1] 直接 panic, 整个 web 包连带变红 —— 那是假阴性里最难查的一种。
	zh, en = strings.ReplaceAll(zh, "\r\n", "\n"), strings.ReplaceAll(en, "\r\n", "\n")
	tip := func(d, key string) string {
		i := strings.Index(d, key+":")
		if i < 0 {
			t.Fatalf("词典里找不到 %s", key)
		}
		j := strings.Index(d[i:], "',\n")
		if j < 0 {
			t.Fatalf("%s 的取值没有找到结尾分隔符", key)
		}
		return d[i : i+j]
	}
	zhTip, enTip := tip(zh, "opt_pdom_tip"), tip(en, "opt_pdom_tip")
	for _, bad := range []string{"覆盖面不变", "覆盖面与默认一致", "一定", "完全一致的覆盖", "unchanged", "identical coverage", "guaranteed coverage"} {
		if strings.Contains(zhTip, bad) || strings.Contains(enTip, bad) {
			t.Errorf("提示里不该出现无条件的承诺 %q", bad)
		}
	}
	for _, must := range []string{"不保证", "多报或漏报", "略慢", "补测"} {
		if !strings.Contains(zhTip, must) {
			t.Errorf("中文提示应当如实说明: %s", must)
		}
	}
	for _, must := range []string{"not guaranteed", "extra or missing", "a little slower", "completed after the crawl", "head start is small"} {
		if !strings.Contains(enTip, must) {
			t.Errorf("英文提示应当如实说明: %s", must)
		}
	}
}
