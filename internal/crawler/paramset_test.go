package crawler

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// 参数名"留哪些"的用例。
//
// 参数名排序改造 (按规则、分数、位置排) 一度把它做成了"先排序再截前 32 个":
// 候选超过 32 个时, 高价值名字 (url、returnUrl、mode) 把站点自造的名字
// (build_dtl_cd、gugunCode、sy_user_code) 挤出了名单 —— 而后者是脚本里明写着的参数,
// 跟认不认得出无关。排序只该改变顺序, 不该改变谁在名单里 (paramScore 自己的说明就是
// "只用来往前排, 不用来往外踢")。所以这里把"改动之前留下的那一批"钉成基线:
// 返回的集合必须是它的超集。

// legacyMineParamNames 是排序改造之前的 MineParamNames 原样复刻: 按规则强弱、再按文件位置
// 取前 maxMinedPerScript 个, 然后按 ASCII 排序。只在测试里当基线用, 不能被正式代码引用。
func legacyMineParamNames(js string) []string {
	if !readsURL(js) && !urlParamRe.MatchString(js) {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n == "" || jsNoise[n] || jsNoise[strings.ToLower(n)] || seen[n] {
			return
		}
		if looksLikeStyleKey(n) {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, n := range mineURLParams(js) {
		add(n)
		if len(out) >= maxMinedPerScript {
			break
		}
	}
	for _, re := range []*regexp.Regexp{getterCallRe, bracketKeyRe} {
		if len(out) >= maxMinedPerScript {
			break
		}
		for _, m := range re.FindAllStringSubmatch(js, 800) {
			add(m[1])
			if len(out) >= maxMinedPerScript {
				break
			}
		}
	}
	sort.Strings(out)
	if len(out) > maxMinedPerScript {
		out = out[:maxMinedPerScript]
	}
	return out
}

// assertSupersetOfLegacy 检查 got 是基线的超集, 多出来的只有认得出的高价值名字, 且不超过额外名额。
func assertSupersetOfLegacy(t *testing.T, label, js string) (got []string) {
	t.Helper()
	got = MineParamNames(js)
	legacy := legacyMineParamNames(js)
	in := map[string]bool{}
	for _, n := range got {
		in[n] = true
	}
	for _, n := range legacy {
		if !in[n] {
			t.Errorf("%s: 改动之前留下的 %q 现在没有了 (返回 %v)", label, n, got)
		}
	}
	if len(got) > len(legacy)+maxMinedExtraPerScript {
		t.Errorf("%s: 比基线多了 %d 个, 超过额外名额 %d", label, len(got)-len(legacy), maxMinedExtraPerScript)
	}
	old := map[string]bool{}
	for _, n := range legacy {
		old[n] = true
	}
	for _, n := range got {
		if !old[n] && paramScore(n) < HighValueParamScore {
			t.Errorf("%s: 多出来的 %q 不是认得出的高价值名字 (分数 %d)", label, n, paramScore(n))
		}
	}
	return got
}

// 候选超过 32 个时, 前 32 个 (改动之前留下的那批) 一个不少, 高价值名字额外补进来。
func TestMineParamNamesKeepsLegacySetAndAddsHighValueNames(t *testing.T) {
	names := siteParamNames("site_p", 40)
	names = append(names[:36], append([]string{"returnUrl"}, names[36:]...)...) // 第 37 个
	names = append(names, "url")                                                // 最后一个
	js := paramURLLiterals(names...)
	got := assertSupersetOfLegacy(t, "40 个自造名字加 returnUrl 和 url", js)

	// 前 32 个 (文件里出现的先后) 全在, 而且顺序还是文件里的先后
	for i := 0; i < maxMinedPerScript; i++ {
		if paramIndexOf(got, names[i]) < 0 {
			t.Fatalf("文件里第 %d 个名字 %s 被挤掉了: %v", i+1, names[i], got)
		}
	}
	// 高价值名字补进来, 排在最前 (按出现先后)
	if len(got) != maxMinedPerScript+2 {
		t.Errorf("应当是 %d 个基线名字加 returnUrl、url 两个, 实际 %d 个: %v", maxMinedPerScript, len(got), got)
	}
	if len(got) >= 2 && (got[0] != "returnUrl" || got[1] != "url") {
		t.Errorf("returnUrl、url 应排最前, 实际前三 %v", got[:3])
	}
	// 站点自造的名字保持文件里的先后
	site := got[2:]
	for i, n := range site {
		if want := fmt.Sprintf("site_p%02d", i); n != want {
			t.Fatalf("自造名字的顺序应保持文件里的先后, 第 %d 位应是 %s, 实际 %s", i, want, n)
		}
	}
}

// 额外名额有上界, 而且分数高的先补; 基线那 32 个照样一个不少。
func TestMineParamNamesExtraAllowanceIsBoundedAndBestFirst(t *testing.T) {
	var names []string
	names = append(names, siteParamNames("site_p", 32)...)
	urlLike := []string{"aaa_url", "bbb_url", "ccc_url", "ddd_url", "eee_url"}                    // 5 分
	echoLike := []string{"q", "query", "search", "keyword", "term", "wd", "msg", "title", "name", // 6 分, 共 10 个 (text 在 jsNoise 里, 不能用)
		"comment"}
	names = append(names, urlLike...)
	names = append(names, echoLike...)
	names = append(names, siteParamNames("late_site", 5)...) // 分数最低, 不该进额外名额
	got := assertSupersetOfLegacy(t, "额外名额", paramURLLiterals(names...))

	if want := maxMinedPerScript + maxMinedExtraPerScript; len(got) != want {
		t.Fatalf("应当正好 %d 个 (32 个基线加 %d 个额外), 实际 %d: %v", want, maxMinedExtraPerScript, len(got), got)
	}
	// 分数高的先补: 先是 6 分的 (按出现先后), 名额还有剩再补 5 分的; 补进来的排在最前,
	// 名额之外的高价值名字和分数不够的自造名字都没份。
	best := append(append([]string{}, echoLike...), urlLike...)
	if len(best) <= maxMinedExtraPerScript {
		t.Fatalf("测试前提不成立: 高价值名字只有 %d 个, 不比额外名额 %d 多", len(best), maxMinedExtraPerScript)
	}
	for i := 0; i < maxMinedExtraPerScript; i++ {
		if got[i] != best[i] {
			t.Fatalf("第 %d 位应是 %s, 实际 %s (%v)", i, best[i], got[i], got)
		}
	}
	for _, n := range best[maxMinedExtraPerScript:] {
		if paramIndexOf(got, n) >= 0 {
			t.Errorf("%s 不该进额外名额 (已超出 %d 个)", n, maxMinedExtraPerScript)
		}
	}
	if paramIndexOf(got, "late_site00") >= 0 {
		t.Error("分数不够高的自造名字不该进额外名额")
	}
	for i := 0; i < maxMinedPerScript; i++ {
		if paramIndexOf(got, names[i]) < 0 {
			t.Fatalf("基线里的 %s 被挤掉了", names[i])
		}
	}
}

// 位置在第 33 位之后、但分数不够高的名字不补: 额外名额只给认得出的高价值名字。
func TestMineParamNamesLateSiteNamesGetNoExtraSlot(t *testing.T) {
	names := siteParamNames("site_p", 45)
	got := assertSupersetOfLegacy(t, "只有自造名字", paramURLLiterals(names...))
	if len(got) != maxMinedPerScript {
		t.Errorf("没有高价值名字时个数跟基线一样, 期望 %d, 实际 %d", maxMinedPerScript, len(got))
	}
}

// 弱规则 (取参数调用、括号取键) 的名字同样只在基线那 32 个内保留, 之外只补高价值名字。
func TestMineParamNamesWeakRuleOverflowKeepsLegacySet(t *testing.T) {
	var b strings.Builder
	b.WriteString("var s=location.search;")
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "u='/x?lit_%02d='+v;", i)
	}
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "p.get('get_%02d');", i)
	}
	b.WriteString("p.get('redirect');")
	got := assertSupersetOfLegacy(t, "弱规则溢出", b.String())
	if paramIndexOf(got, "redirect") < 0 {
		t.Errorf("排在最后的 redirect 是高价值名字, 应当补进来: %v", got)
	}
}

// 候选不超过 32 个时集合跟基线完全一样, 不多不少 (变的只是顺序)。
func TestMineParamNamesSetIdenticalToLegacyWhenCapDoesNotBind(t *testing.T) {
	for _, js := range []string{
		paramURLLiterals(siteParamNames("a", 10)...),
		paramURLLiterals(append(siteParamNames("b", 31), "url")...),
		`var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`,
	} {
		got := append([]string(nil), MineParamNames(js)...)
		legacy := legacyMineParamNames(js)
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(legacy, ",") {
			t.Errorf("集合应跟基线一样:\n  基线 %v\n  现在 %v", legacy, got)
		}
	}
}

// 真实站点 (isale.land.example.com) 公共脚本里的 URL 字面量摘录: 59 个 ?name=, 超过上限。
//
// 基线留下的 build_dtl_cd、gugunCode、sy_user_code 一个不能少 (一度被 mode、returnUrl、url 挤掉),
// returnUrl 和 url 照样要在, 而且排在 DOM 检测每页取的前 12 个里。
func TestMineParamNamesRealCommonJSExcerptKeepsLegacyNamesAndUrlParams(t *testing.T) {
	js := readCrawlerTestdata(t, "urlparams_common_excerpt.js")
	got := assertSupersetOfLegacy(t, "common.js 摘录", js)

	for _, n := range []string{"build_dtl_cd", "gugunCode", "sy_user_code"} {
		if paramIndexOf(got, n) < 0 {
			t.Errorf("站点自造的 %s 不该被挤掉: %v", n, got)
		}
	}
	for _, n := range []string{"returnUrl", "url"} {
		if i := paramIndexOf(got, n); i < 0 || i >= 12 {
			t.Errorf("%s 应在前 12 个 (DOM 检测每页只取 12 个), 实际位置 %d: %v", n, i, got)
		}
	}
	if len(got) > maxMinedPerScript+maxMinedExtraPerScript {
		t.Errorf("个数超过 %d: %d", maxMinedPerScript+maxMinedExtraPerScript, len(got))
	}
	// 可复现: 同一份输入每次给出同一个顺序 (DOM 检测的前 12 个由它决定)
	for i := 0; i < 5; i++ {
		if again := MineParamNames(js); strings.Join(again, ",") != strings.Join(got, ",") {
			t.Fatalf("第 %d 次结果不一样:\n  %v\n  %v", i, got, again)
		}
	}
}

// 整份真实样本 (RSCAN_REAL_DATA 指向的目录, 没给就跳过): 每个文件上返回的集合都是基线的超集。
func TestMineParamNamesRealFilesKeepLegacySet(t *testing.T) {
	dir := realDataDirOrSkip(t)
	var files []string
	for _, pat := range []string{"*.js", filepath.Join("pages", "js", "*.js")} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		files = append(files, m...)
	}
	if len(files) == 0 {
		t.Skip("目录里没有 .js 样本")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		assertSupersetOfLegacy(t, filepath.Base(f), string(b))
	}
}
