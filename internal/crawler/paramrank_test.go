package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"unsafe"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/httpx"
)

// 参数名排序的用例。
//
// 原来单个脚本留下"按规则、再按文件位置的前 32 个", 然后按 ASCII 排序交出去。
// 下游 DOM 检测每页只取前 12 个, 于是实际测的是字母表最靠前的 12 个;
// 而位置靠后的 url、returnUrl 之类一出现就该测的名字, 排到第 33 位之后就整个丢了。

// realDataDirOrSkip 取真实样本目录 (环境变量 RSCAN_REAL_DATA), 没给就跳过:
// 整份原文体积大, 不进仓库, 跑得到才跑。
func realDataDirOrSkip(t *testing.T) string {
	t.Helper()
	d := os.Getenv("RSCAN_REAL_DATA")
	if d == "" {
		t.Skip("没给 RSCAN_REAL_DATA (真实样本目录), 跳过")
	}
	return d
}

func readFileString(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

func paramIndexOf(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

// paramURLLiterals 拼出一段"读 URL + 一串 ?name= 字面量"的脚本。
func paramURLLiterals(names ...string) string {
	var b strings.Builder
	b.WriteString("var s=location.search;")
	for _, n := range names {
		fmt.Fprintf(&b, "u='/api/x?%s='+v;", n)
	}
	return b.String()
}

func siteParamNames(prefix string, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("%s%02d", prefix, i))
	}
	return out
}

// 位置靠后的高价值名字要被提到前面, 而不是因为排在第 33 位之后被丢掉;
// 同时前 32 个 (改动之前留下的那批) 一个不少 —— 高价值名字是额外补进来的, 不是挤掉别人 (见 paramset_test.go)。
func TestMineParamNamesKeepsHighValueNamesBeyondPositionCap(t *testing.T) {
	names := siteParamNames("site_p", 40)
	names = append(names[:36], append([]string{"returnUrl"}, names[36:]...)...) // 第 37 个
	names = append(names, "url")                                                // 最后一个
	got := MineParamNames(paramURLLiterals(names...))

	if len(got) != maxMinedPerScript+2 {
		t.Fatalf("前 %d 个不变, 再额外补 returnUrl 和 url: 期望 %d 个, 实际 %d", maxMinedPerScript, maxMinedPerScript+2, len(got))
	}
	if got[0] != "returnUrl" || got[1] != "url" {
		t.Errorf("高价值名字应排最前 (按出现先后), 实际前三 %v", got[:3])
	}
	// 站点自造的名字保持文件里的先后, 前 32 个一个都没被挤掉
	for i := 0; i < maxMinedPerScript; i++ {
		if want := fmt.Sprintf("site_p%02d", i); got[2+i] != want {
			t.Fatalf("第 %d 位应是 %s, 实际 %s (%v)", 2+i, want, got[2+i], got)
		}
	}
	if paramIndexOf(got, "site_p32") >= 0 {
		t.Error("位置排在 32 之后的自造名字不是高价值名字, 不该进名单")
	}
}

// 控制用例: 没有高价值名字时, 留哪 32 个跟原来完全一样 (文件里的前 32 个)。
// 集合不变, 变的只是顺序 (见下一条)。
func TestMineParamNamesWithoutHighValueNamesKeepsSameSet(t *testing.T) {
	names := reversedSiteParamNames()
	got := MineParamNames(paramURLLiterals(names...))
	if len(got) != maxMinedPerScript {
		t.Fatalf("期望 %d 个, 实际 %d", maxMinedPerScript, len(got))
	}
	want := map[string]bool{}
	for _, n := range names[:maxMinedPerScript] {
		want[n] = true
	}
	for _, n := range got {
		if !want[n] {
			t.Errorf("%s 不在文件里的前 %d 个名字里", n, maxMinedPerScript)
		}
	}
}

// 顺序是文件里的出现先后, 不再是 ASCII。
func TestMineParamNamesOrderIsFilePositionNotAlphabet(t *testing.T) {
	names := reversedSiteParamNames()
	got := MineParamNames(paramURLLiterals(names...))
	for i := range got {
		if got[i] != names[i] {
			t.Fatalf("第 %d 位应是文件里第 %d 个名字 %s, 实际 %s", i, i+1, names[i], got[i])
		}
	}
}

// 40 个自造名字, 故意倒着写: 出现顺序和字母顺序相反, 才分得清谁在排序。
func reversedSiteParamNames() []string {
	names := siteParamNames("zz_", 40)
	for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
		names[i], names[j] = names[j], names[i]
	}
	return names
}

// 规则强弱排在分数之前: URL 字面量里的自造名字, 排在括号取键里的 q 前面。
// 强规则里的名字是应用自己拼 URL 时写的, 比"对象键恰好叫 q"可信得多。
func TestMineParamNamesRuleStrengthComesBeforeScore(t *testing.T) {
	js := `var s=location.search; u='/x?site_specific='+a; var v=parsed['q'];`
	got := MineParamNames(js)
	if i, j := paramIndexOf(got, "site_specific"), paramIndexOf(got, "q"); i < 0 || j < 0 || i > j {
		t.Errorf("URL 字面量的名字应排在括号取键的 q 前面, 实际 %v", got)
	}
}

// 排序不能丢名字: 候选不超过上限时, 集合跟原来完全一样, 只是顺序变了。
func TestMineParamNamesSetUnchangedBelowCap(t *testing.T) {
	js := `var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`
	got := append([]string(nil), MineParamNames(js)...)
	sort.Strings(got)
	want := []string{"a_name", "b_name", "q", "url"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("期望集合 %v, 实际 %v", want, got)
	}
}

// 顺序: 规则强的在前, 同一规则内高价值名字在前 —— url 虽然出现得比 b_name 晚, 排在它前面。
func TestMineParamNamesOrderAcrossRules(t *testing.T) {
	js := `var s=location.search; u='/x?b_name='+a; u2='/y?url='+a; var v=p.get('a_name'); w=parsed['q'];`
	got := MineParamNames(js)
	want := []string{"url", "b_name", "a_name", "q"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("期望 %v, 实际 %v", want, got)
	}
}

// 挖出来的名字不能把整份脚本钉在内存里。
//
// 正则取出的名字是脚本全文的子串, 直接留着的话, 一个 4MB 的打包产物
// 只要有一个名字被缓存, 这 4MB 就一直释放不了 —— 而这些名字要跟着脚本缓存
// 和页面记录活到扫描结束。
func TestMineParamNamesDoNotAliasScriptBody(t *testing.T) {
	js := paramURLLiterals(append(siteParamNames("site_p", 10), "returnUrl")...) + strings.Repeat("/*x*/", 1000)
	got := MineParamNames(js)
	if len(got) == 0 {
		t.Fatal("没挖出名字, 用例无效")
	}
	lo := uintptr(unsafe.Pointer(unsafe.StringData(js)))
	hi := lo + uintptr(len(js))
	for _, n := range got {
		p := uintptr(unsafe.Pointer(unsafe.StringData(n)))
		if p >= lo && p < hi {
			t.Errorf("名字 %q 仍指向脚本全文的内存", n)
		}
	}
}

// 真实站点 (isale.land.example.com) 的公共脚本里的 URL 字面量。
// testdata/urlparams_common_excerpt.js 是从 292KB 的原文里按同一条规则摘出来的全部字面量,
// 对它和对原文跑出来的结果一模一样 (见下面的整份原文用例)。
//
// 这份脚本里有 59 个 ?name= 字面量, 而上限是 32 个。returnUrl 和 url 都排在第 33 位之后,
// 原来直接被丢掉, DOM 检测永远不会去试它们 —— 而它们恰恰是跳转类参数。
func TestMineParamNamesRealCommonJSKeepsUrlParams(t *testing.T) {
	got := MineParamNames(readCrawlerTestdata(t, "urlparams_common_excerpt.js"))
	if len(got) > maxMinedPerScript+maxMinedExtraPerScript {
		t.Errorf("上限不该变 (前 %d 个加至多 %d 个额外名额): %d", maxMinedPerScript, maxMinedExtraPerScript, len(got))
	}
	if i := paramIndexOf(got, "returnUrl"); i < 0 || i > 2 {
		t.Errorf("returnUrl 应在最前面, 实际位置 %d: %v", i, got)
	}
	if i := paramIndexOf(got, "url"); i < 0 || i > 2 {
		t.Errorf("url 应在最前面, 实际位置 %d: %v", i, got)
	}
	// 站点自造的名字 (SYMap、sy_xpos 这一类) 仍占着后面的名额, 没有被高价值名字清空
	for _, n := range []string{"SYMap", "sy_xpos", "supp_cd", "disp_level"} {
		if paramIndexOf(got, n) < 0 {
			t.Errorf("站点自造的 %s 不该被挤掉: %v", n, got)
		}
	}
}

// 整份真实原文 (292KB, 跑不到文件就跳过) 上的结果必须和摘录一致。
func TestMineParamNamesRealCommonJSExcerptMatchesFull(t *testing.T) {
	dir := realDataDirOrSkip(t)
	full, err := readFileString(dir + "/common.js")
	if err != nil {
		t.Skip(err)
	}
	a := MineParamNames(full)
	b := MineParamNames(readCrawlerTestdata(t, "urlparams_common_excerpt.js"))
	if strings.Join(a, ",") != strings.Join(b, ",") {
		t.Errorf("摘录和原文的结果不一致:\n  原文 %v\n  摘录 %v", a, b)
	}
}

func TestMergeRankedTakesTurnsByRank(t *testing.T) {
	got := mergeRanked(
		[]string{"a", "b", "c"},
		nil,
		[]string{"x", "a", "y", "z"},
	)
	want := []string{"a", "x", "b", "c", "y", "z"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("期望 %v, 实际 %v", want, got)
	}
	if got := mergeRanked(); len(got) != 0 {
		t.Errorf("没有名单时应为空, 实际 %v", got)
	}
	// 同名只留最靠前的一个, 不改变各自名单里其余名字的相对顺序
	got = mergeRanked([]string{"p", "q"}, []string{"q", "p", "r"})
	if strings.Join(got, ",") != "p,q,r" {
		t.Errorf("去重结果不对: %v", got)
	}
}

// 页面级的合并要按名次轮流取: 一个大脚本不能把小脚本的头名挤到几十名之外。
//
// 原来是把全部名字放一起按 ASCII 排序, 头名靠什么排全看首字母。
func TestMineScriptsInterleavesScriptsByRank(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/big.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, paramURLLiterals(siteParamNames("a_big", 32)...))
	})
	mux.HandleFunc("/small.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, paramURLLiterals("z_only_here"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Targets = []string{srv.URL + "/"}
	cfg.RateLimit = 0
	if err := cfg.Compile(); err != nil {
		t.Fatalf("配置编译失败: %v", err)
	}
	c := New(cfg, httpx.New(cfg))
	base, _ := url.Parse(srv.URL + "/")
	got := c.mineScripts(context.Background(), base, ScriptRefs{
		External: []string{srv.URL + "/big.js", srv.URL + "/small.js"},
	}).Params

	if len(got) != 33 {
		t.Fatalf("应当合并出 33 个名字, 实际 %d: %v", len(got), got)
	}
	if got[0] != "a_big00" || got[1] != "z_only_here" {
		t.Errorf("小脚本的头名应紧跟大脚本的头名, 实际前三 %v", got[:3])
	}
	if got[2] != "a_big01" {
		t.Errorf("之后按名次轮流, 实际前三 %v", got[:3])
	}
}

// 端点的路径和参数名同样是脚本全文的子串, 而它们会被登记成注入点活到扫描结束。
// 深挖名额放宽之后取回的分包更多, 不拷贝的话每个分包都被一个参数名钉在内存里。
func TestDedupeEndpointsDoNotAliasScriptBody(t *testing.T) {
	js := `fetch("/api/orders/list?status=1&sort_by=2");` + strings.Repeat("/*x*/", 1000)
	eps := dedupeEndpoints(MineEndpoints(js))
	if len(eps) == 0 || len(eps[0].Params) == 0 {
		t.Fatalf("没挖出端点, 用例无效: %+v", eps)
	}
	lo := uintptr(unsafe.Pointer(unsafe.StringData(js)))
	hi := lo + uintptr(len(js))
	inBody := func(s string) bool {
		p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		return p >= lo && p < hi
	}
	for _, e := range eps {
		if inBody(e.Path) {
			t.Errorf("端点路径 %q 仍指向脚本全文的内存", e.Path)
		}
		for _, p := range e.Params {
			if inBody(p) {
				t.Errorf("端点参数 %q 仍指向脚本全文的内存", p)
			}
		}
	}
	// 拷贝不改变内容, 也不改变归并结果
	merged := dedupeEndpoints([]MinedEndpoint{
		{Path: "/a", Params: []string{"x", "y"}},
		{Path: "/a", Params: []string{"y", "z"}},
		{Path: "/b", Params: []string{"q"}},
	})
	if len(merged) != 2 || strings.Join(merged[0].Params, ",") != "x,y,z" || merged[1].Path != "/b" {
		t.Errorf("归并结果变了: %+v", merged)
	}
}
