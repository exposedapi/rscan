package scanner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/model"
)

func slotsFor(t *testing.T, target DOMTarget) []slot {
	t.Helper()
	return buildSlots(target, "xqtest01", maxDOMParamsPerPage)
}

// TestFragmentProbeNeverTouchesQuery 是这一层最重要的一条。
//
// 片段探测之所以能穿过 WAF, 就是因为片段根本不会随 HTTP 请求发出去。
// 一旦有参数漏进了查询串, 这个性质立刻失效: 实测往 URL 里塞十几个
// 陌生参数会被 Akamai 直接返回拦截页, 而同一个页面只放片段完全正常。
func TestFragmentProbeNeverTouchesQuery(t *testing.T) {
	target := DOMTarget{
		URL:    "https://a.example.com/recherche",
		Params: []string{"search_api_fulltext", "sort", "page"},
	}
	u := FragmentProbeURL(target.URL, FragmentSlots(slotsFor(t, target)))

	hash := strings.Index(u, "#")
	if hash < 0 {
		t.Fatalf("探测 URL 应当带片段: %s", u)
	}
	if strings.Contains(u[:hash], "?") {
		t.Errorf("片段探测绝不能往查询串里写任何东西, 实际 %s", u[:hash])
	}
	if !strings.HasPrefix(u[hash:], "#?") {
		t.Errorf("片段应当拼成查询串形式, 实际 %s", u[hash:])
	}
	for _, p := range target.Params {
		if !strings.Contains(u[hash:], p+"=") {
			t.Errorf("片段里缺少参数 %s: %s", p, u[hash:])
		}
	}
}

// TestFragmentProbeCoversBothReadingStyles 验证一份片段同时覆盖两类读法。
func TestFragmentProbeCoversBothReadingStyles(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q"}}
	slots := slotsFor(t, target)
	u := FragmentProbeURL(target.URL, FragmentSlots(slots))
	frag := u[strings.Index(u, "#")+1:]

	var whole, perParam string
	for _, s := range slots {
		switch s.kind {
		case slotFragmentWhole:
			whole = s.taint
		case slotFragmentQuery:
			if s.param == "q" {
				perParam = s.taint
			}
		}
	}
	// 解析片段的脚本会拿到单个参数的污点
	if !strings.Contains(frag, "q="+perParam) {
		t.Errorf("片段里应有按参数区分的污点: %s", frag)
	}
	// 读取整个片段的脚本会拿到整串, 里面同样含有污点
	if !strings.Contains(frag, whole) {
		t.Errorf("片段里应有代表整段读法的污点: %s", frag)
	}
}

// TestQueryProbeIsBatched 验证查询串探测被切成小批。
// 一次塞太多陌生参数正是触发防护的原因。
func TestQueryProbeIsBatched(t *testing.T) {
	target := DOMTarget{
		URL:    "https://a.example.com/s",
		Params: []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"},
	}
	urls := QueryProbeURL(target.URL, QuerySlots(slotsFor(t, target)))
	if len(urls) < 2 {
		t.Fatalf("参数较多时应当分批, 实际只有 %d 个 URL", len(urls))
	}
	for _, u := range urls {
		n := strings.Count(u, "=")
		if n > maxQueryProbeParams {
			t.Errorf("单批参数数量超过上限 %d: %s", maxQueryProbeParams, u)
		}
		if strings.Contains(u, "#") {
			t.Errorf("查询串探测不应带片段: %s", u)
		}
	}
}

// TestQueryProbeSkipsBracketParams 验证带方括号的参数不进查询串。
// Drupal 的 f[0] 这类 facet 参数放进查询串极易被判成攻击特征, 且几乎不可能是 XSS 入口。
func TestQueryProbeSkipsBracketParams(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/s", Params: []string{"f[0]", "q"}}
	urls := QueryProbeURL(target.URL, QuerySlots(slotsFor(t, target)))
	for _, u := range urls {
		if strings.Contains(u, "f%5B0%5D") || strings.Contains(u, "f[0]") {
			t.Errorf("带方括号的参数不应进入查询串探测: %s", u)
		}
	}
	if !safeParamName("search_api_fulltext") {
		t.Error("普通参数名应当被接受")
	}
	for _, bad := range []string{"f[0]", "a b", "x<y", "", strings.Repeat("a", 65)} {
		if safeParamName(bad) {
			t.Errorf("%q 不应被接受", bad)
		}
	}
}

func TestPayloadURLPerSlotKind(t *testing.T) {
	base := "https://a.example.com/p?keep=1"
	payload := "<svg onload=alert(1)>"

	cases := []struct {
		name  string
		s     slot
		check func(string) bool
		want  string
	}{
		{"整段片段", slot{kind: slotFragmentWhole},
			func(u string) bool { return strings.Contains(u, "#%3Csvg") }, "片段直接是编码后的 payload"},
		{"片段查询串", slot{kind: slotFragmentQuery, param: "q"},
			func(u string) bool { return strings.Contains(u, "#?q=%3Csvg") }, "片段里是 ?q=payload"},
		{"片段裸键值", slot{kind: slotFragmentBare, param: "q"},
			func(u string) bool { return strings.Contains(u, "#q=%3Csvg") }, "片段里是 q=payload"},
		{"查询串", slot{kind: slotQuery, param: "q"},
			func(u string) bool { return strings.Contains(u, "q=%3Csvg") && !strings.Contains(u, "#") }, "写进查询串且无片段"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := PayloadURL(base, c.s, payload)
			if !c.check(u) {
				t.Errorf("%s, 实际 %s", c.want, u)
			}
			if !strings.Contains(u, "keep=1") {
				t.Errorf("原有查询参数应当保留: %s", u)
			}
		})
	}
}

// TestAttributeSingleTaint 验证单个污点能准确归因到具体参数。
func TestAttributeSingleTaint(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q", "name"}}
	slots := slotsFor(t, target)

	var want slot
	for _, s := range slots {
		if s.kind == slotFragmentQuery && s.param == "name" {
			want = s
		}
	}
	got, ok := attribute(slots, "<div>"+want.taint+"</div>")
	if !ok {
		t.Fatal("应当归因成功")
	}
	if got.param != "name" || got.kind != slotFragmentQuery {
		t.Errorf("归因错误: 得到 %s", got.Label())
	}
}

// TestAttributeMultipleTaintsMeansWholeFragment 验证读取整段片段的情形。
//
// 一次探测往片段里放了多个污点。如果 sink 取值里同时出现好几个,
// 说明脚本读的是整个片段而不是某个参数, 归到"整段"上只报一条,
// 否则同一个问题会被重复报成十几条。
func TestAttributeMultipleTaintsMeansWholeFragment(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{"q", "name", "id"}}
	slots := slotsFor(t, target)

	var all []string
	for _, s := range slots {
		if s.IsFragment() {
			all = append(all, s.taint)
		}
	}
	got, ok := attribute(slots, "<div>"+strings.Join(all, "&")+"</div>")
	if !ok {
		t.Fatal("应当归因成功")
	}
	if got.kind != slotFragmentWhole {
		t.Errorf("多个污点同时出现应归为整段片段, 实际 %s", got.Label())
	}
}

func TestAttributeNoMatch(t *testing.T) {
	slots := slotsFor(t, DOMTarget{URL: "https://a.example.com/p", Params: []string{"q"}})
	if _, ok := attribute(slots, "<div>页面自身的内容</div>"); ok {
		t.Error("不含任何污点时不应归因")
	}
}

// TestBuildDOMTargetsIncludesFormActions 验证只被表单指向、没有任何链接指过去的页面
// 同样会成为检测目标。真实案例里那个搜索页就是这么找到的。
func TestBuildDOMTargetsIncludesFormActions(t *testing.T) {
	pages := []string{"https://a.example.com/"}
	points := []*model.InjectionPoint{
		{
			Base: &model.Request{
				Method: http.MethodGet, URL: "https://a.example.com/recherche",
				BodyKind: model.BodyNone,
			},
			Location: model.LocQuery, Name: "search_api_fulltext",
		},
	}
	targets := BuildDOMTargets(pages, points, nil, nil)

	var found *DOMTarget
	for i := range targets {
		if strings.HasSuffix(targets[i].URL, "/recherche") {
			found = &targets[i]
		}
	}
	if found == nil {
		t.Fatalf("表单的提交地址应当成为检测目标, 实际 %+v", targets)
	}
	hit := false
	for _, p := range found.Params {
		if p == "search_api_fulltext" {
			hit = true
		}
	}
	if !hit {
		t.Errorf("表单字段名应当成为该页面的候选参数, 实际 %v", found.Params)
	}
}

// TestDedupeNamesPrefersPageOwnParams 验证页面自身的参数排在通用参数之前。
func TestDedupeNamesPrefersPageOwnParams(t *testing.T) {
	names := dedupeNames("https://a.example.com/p?zzz_own=1", []string{"from_form"}, 5)
	if len(names) != 5 {
		t.Fatalf("应当取满 5 个, 实际 %d", len(names))
	}
	if names[0] != "zzz_own" {
		t.Errorf("页面自身的参数应排第一, 实际 %v", names)
	}
	if names[1] != "from_form" {
		t.Errorf("表单来源的参数应排第二, 实际 %v", names)
	}
}

// TestTaintSuffixNoPrefixCollision 覆盖一次真实踩到的归因错误。
//
// 归因用的是子串匹配。后缀不定长时, 前缀+"a" 会成为 前缀+"aa" 的前缀,
// 第 27 个槽位一出现, 前面的槽位就开始互相串 —— 实测表现为
// localStorage 的命中被归因成了 location.hash 的某个参数。
func TestTaintSuffixNoPrefixCollision(t *testing.T) {
	seen := map[string]bool{}
	var all []string
	for i := 0; i < 200; i++ {
		s := taintSuffix(i)
		if seen[s] {
			t.Fatalf("第 %d 个后缀重复: %q", i, s)
		}
		seen[s] = true
		all = append(all, s)
	}
	for i, a := range all {
		for j, b := range all {
			if i != j && strings.HasPrefix(b, a) {
				t.Fatalf("后缀 %q 是 %q 的前缀, 子串匹配会串号", a, b)
			}
		}
	}
}

// TestAttributeWithManySlots 验证槽位很多时归因依然准确。
func TestAttributeWithManySlots(t *testing.T) {
	target := DOMTarget{URL: "https://a.example.com/p", Params: []string{
		"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l",
	}}
	slots := buildSlots(target, "xqtest01", maxDOMParamsPerPage)
	if len(slots) < 27 {
		t.Fatalf("这条用例需要超过 26 个槽位才有意义, 实际 %d", len(slots))
	}

	for i := range slots {
		want := slots[i]
		got, ok := attribute(slots, "<div>"+want.taint+"</div>")
		if !ok {
			t.Fatalf("槽位 %d 归因失败", i)
		}
		if got.taint != want.taint {
			t.Errorf("槽位 %d 归因错误: 期望 %s, 得到 %s", i, want.Label(), got.Label())
		}
	}
}

// TestNonURLSourcesPresent 验证非 URL 的输入源都在槽位里。
func TestNonURLSourcesPresent(t *testing.T) {
	slots := buildSlots(DOMTarget{URL: "https://a.example.com/p"}, "xqtest01", 4)
	want := map[string]bool{
		"window.name": false, "document.referrer": false,
		"postMessage": false, "localStorage": false, "document.cookie": false,
	}
	for _, s := range NonURLSlots(slots) {
		if _, ok := want[s.Label()]; ok {
			want[s.Label()] = true
		}
		if s.IsURL() {
			t.Errorf("%s 不应被当作 URL 位置", s.Label())
		}
	}
	for k, hit := range want {
		if !hit {
			t.Errorf("缺少输入源 %s", k)
		}
	}

	st := SourceTaintsFor(NonURLSlots(slots))
	if st.Name == "" || st.Referrer == "" || st.Message == "" || st.Storage == "" || st.Cookie == "" {
		t.Errorf("布置指令不完整: %+v", st)
	}
	if st.Name == st.Referrer {
		t.Error("不同输入源必须用不同的污点, 否则无法归因")
	}
}

// TestURLSinkRequiresTaintAtStart 覆盖一次系统性误报。
//
// 很多站点会把当前页面的 URL 拼回到某个链接里 (语言切换、分享按钮、canonical),
// 于是往地址里加任何一个参数, 它都会出现在某个 a.href 里。
// 实测一个站点因此在几十个页面上报出两百多条"任意参数流入 a.href", 全是噪声。
//
// 判据和反射型那边一致: javascript: 伪协议必须占满整个 URL 才生效,
// 落在 /page?x=<污点> 中间就只是一段普通文本。
func TestURLSinkRequiresTaintAtStart(t *testing.T) {
	const taint = "xqabc12aa"

	exploitable := []string{
		taint,
		taint + "/path",
		"  " + taint,
		string([]byte{0x09, 0x0a}) + taint,
	}
	for _, v := range exploitable {
		if !controlsURLStart(v, taint) {
			t.Errorf("污点占据了开头, 应当判为可控: %q", v)
		}
	}

	notExploitable := []string{
		"/page?x=" + taint,
		"/page?x=" + taint + "&y=1",
		"https://a.example.com/?q=" + taint,
		"/a/" + taint + "/b",
		"javascript:alert(1)" + taint,
	}
	for _, v := range notExploitable {
		if controlsURLStart(v, taint) {
			t.Errorf("污点落在 URL 中间, 不应判为可控: %q", v)
		}
	}
}

// TestURLSinksListed 验证所有接收 URL 的 sink 都登记在册。
// 漏掉一个, 那个 sink 上就会重新出现成片的误报。
func TestURLSinksListed(t *testing.T) {
	for _, s := range []string{
		"a.href", "script.src", "iframe.src", "img.src", "form.action",
		"object.data", "location.href", "location.assign", "location.replace",
		"window.open", "setAttribute:href", "setAttribute:src",
	} {
		if !urlSinks[s] {
			t.Errorf("%s 接收的是 URL, 必须登记进 urlSinks", s)
		}
	}
	// HTML 与代码类 sink 不受这条规则约束: 污点落在中间照样能注入
	for _, s := range []string{"innerHTML", "document.write", "eval", "Function", "setAttribute:onerror"} {
		if urlSinks[s] {
			t.Errorf("%s 不是 URL 类 sink, 不该受起点约束", s)
		}
	}
}

// TestDOMPatternCapping 验证同一种数据流模式不会刷屏。
func TestDOMPatternCapping(t *testing.T) {
	cfg := config.Default()
	cfg.Targets = []string{"https://a.example.com/"}
	if err := cfg.Compile(); err != nil {
		t.Fatal(err)
	}
	sc := New(cfg, nil, nil)

	kept := 0
	for i := 0; i < 30; i++ {
		// 参数名不同, 但背后是同一段代码, 应当归并计数
		src := "location.search:param" + string(rune('a'+i%26))
		if ok, _ := sc.takeDOMPattern(src, "innerHTML"); ok {
			kept++
		}
	}
	if kept != maxPerDOMPattern {
		t.Errorf("同一种模式最多保留 %d 条, 实际 %d", maxPerDOMPattern, kept)
	}

	// 不同的 sink 各自计数
	if ok, _ := sc.takeDOMPattern("location.search:x", "eval"); !ok {
		t.Error("不同 sink 应当独立计数")
	}

	folded := sc.DOMPatternSummary()
	if folded["location.search -> innerHTML"] != 30 {
		t.Errorf("折叠统计应当记下完整次数, 实际 %v", folded)
	}
}
