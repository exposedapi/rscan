package crawler

import (
	"sort"
	"strings"
	"testing"
)

// 配额不够时, 留下来的必须是更可能有回显的那些。
//
// 背景: 实测 某科研站 归并出 2159 个不同端点, 按 800 的配额只能留三分之一。
// 原来在"带参数"这一档内部按字典序排 —— 留下哪些全看参数名首字母,
// 等于按首字母抽签。打分不增加任何请求, 只是把同样的配额花在对的地方。
func TestSearchLikeParamsOutrankOpaqueOnes(t *testing.T) {
	if paramScore("q") <= paramScore("sessionid") {
		t.Error("搜索词的回显概率远高于会话标识, 应当排在前面")
	}
	if paramScore("redirect") <= paramScore("timestamp") {
		t.Error("跳转参数通向 URL 属性和跳转 sink, 应当排在时间戳前面")
	}
	if paramScore("keyword") <= paramScore("lang") {
		t.Error("关键字比语言码更可能原样回显")
	}
}

// 认不出来的参数名不能被踢掉, 只是排在后面。
//
// 这条直接对着用户最初问的那个真漏洞: blog.example.com 的 centerLatitude,
// 站点自造的名字, 任何名单里都没有, 但它确实有回显。
// 名单只用来往前排, 不用来往外踢。
func TestUnknownParamStillCounts(t *testing.T) {
	if paramScore("centerLatitude") <= 0 {
		t.Error("认不出的参数名也要有正分, 否则会被排到没有参数的端点后面")
	}
	if paramScore("centerLatitude") >= paramScore("q") {
		t.Error("认不出的名字不该和搜索词同级")
	}
	// 没有名字才是 0
	if paramScore("") != 0 {
		t.Error("空参数名应当是 0 分")
	}
}

// 拼出来的地址类参数名要能靠后缀认出来。
func TestURLSuffixParamsRecognised(t *testing.T) {
	for _, n := range []string{"returnUrl", "backUrl", "imgSrc", "shareLink", "callbackUri"} {
		if paramScore(n) < scoreTemplate {
			t.Errorf("%s 看起来是地址类参数, 得分偏低 (%d)", n, paramScore(n))
		}
	}
}

// 端点得分取参数里的最高分, 不是求和。
//
// 求和的话, 一个带十个无关参数的端点会排到带 q 的那个前面, 完全本末倒置。
func TestEndpointScoreTakesBestParam(t *testing.T) {
	many := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	one := []string{"q"}
	if endpointScore(many) >= endpointScore(one) {
		t.Errorf("十个无关参数 (%d 分) 不该压过一个搜索词 (%d 分)",
			endpointScore(many), endpointScore(one))
	}
	if endpointScore(nil) != 0 {
		t.Error("没有参数的端点应当是 0 分")
	}
}

// 大小写和空白不该影响判定。
func TestParamScoreIsCaseInsensitive(t *testing.T) {
	for _, n := range []string{"Q", " q ", "REDIRECT", "Keyword"} {
		if paramScore(n) < scoreTemplate {
			t.Errorf("%q 应当被认出来, 实际 %d 分", n, paramScore(n))
		}
	}
}

// 排序整体要把带参数的排在最前, 其次才看相关度。
//
// 这个优先级不能倒: 没有参数就没有注入点, 一个 0 参数端点排到带 q 的前面
// 是纯粹的浪费。
func TestParamBearingStillBeatsScore(t *testing.T) {
	c := newRankTestCrawler(t)
	raw := []string{
		"https://a.example.com/noparams",
		"https://a.example.com/x?sessionid=abc",
	}
	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints < 2 {
		t.Fatalf("两个端点都该被采纳, 实际 %d 个", st.Endpoints)
	}
	// 带参数的那个要排在前面
	first := strings.Join(seeds[:1], "")
	if !strings.Contains(first, "sessionid") {
		t.Errorf("带参数的端点应当排在最前, 实际首条是 %s", first)
	}
}

func newRankTestCrawler(t *testing.T) *Crawler {
	t.Helper()
	return gateCrawler(t)
}

// 配额被吃满时, 高价值端点必须挤掉低价值的。
//
// 这条是整个打分改动的意义所在, 也是唯一能证明它有用的测试形状:
// 造一批字母序靠前但参数无关紧要的端点填满配额, 再放几个字母序靠后
// 但带着搜索词和跳转参数的。按字典序排的话后者一个都进不来 ——
// 实测 某科研站 就是这个局面, 2159 个端点只能留 800 个。
func TestValuableEndpointsSurviveTheCap(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 50

	var raw []string
	// 60 个字母序靠前、参数无关紧要的端点
	for i := 0; i < 60; i++ {
		raw = append(raw, fmtURL("aaa", i, "sessionid"))
	}
	// 3 个字母序靠后、参数高价值的端点
	raw = append(raw,
		"https://a.example.com/zzz1?q=x",
		"https://a.example.com/zzz2?redirect=x",
		"https://a.example.com/zzz3?keyword=x")

	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints != 50 {
		t.Fatalf("配额是 50, 实际采纳 %d 个", st.Endpoints)
	}
	joined := strings.Join(seeds, " ")
	for _, want := range []string{"q=x", "redirect=x", "keyword=x"} {
		if !strings.Contains(joined, want) {
			t.Errorf("高价值端点 %s 被配额挤掉了 —— 打分没起作用", want)
		}
	}
}

func fmtURL(prefix string, i int, param string) string {
	return "https://a.example.com/" + prefix + string(rune('a'+i%26)) +
		string(rune('a'+(i/26)%26)) + "?" + param + "=1"
}

// 反向验证: 如果按字典序排, 同样的局面下高价值端点一个都进不来。
//
// 没有这一条, 上面那个测试可能只是碰巧通过 —— 万一 60 个填充端点
// 本来就填不满配额, 打分起没起作用根本看不出来。
func TestCapWouldDropValuableOnesWithoutScoring(t *testing.T) {
	var sigs []string
	for i := 0; i < 60; i++ {
		sigs = append(sigs, "GET a.example.com/aaa"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+" sessionid")
	}
	valuable := []string{
		"GET a.example.com/zzz1 q",
		"GET a.example.com/zzz2 redirect",
		"GET a.example.com/zzz3 keyword",
	}
	sigs = append(sigs, valuable...)
	sort.Strings(sigs) // 老行为: 纯字典序
	kept := map[string]bool{}
	for _, s := range sigs[:50] {
		kept[s] = true
	}
	for _, v := range valuable {
		if kept[v] {
			t.Fatalf("字典序下 %s 竟然进了前 50, 这个用例说明不了问题", v)
		}
	}
}
