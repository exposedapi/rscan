package crawler

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readsURL 必须和 urlReadRe.MatchString 永远给出同一个答案。
//
// 这是一次纯粹的提速: 判据一个字都不能改。urlReadRe 既是判据本身,
// 也是这里的参照物 —— 前置检查只能否定、不能肯定, 这条守卫盯的就是
// 它有没有多否定掉什么。urlReadWords 里少写一个词, 就会有一整类
// 读 URL 的脚本被静默跳过, 而表现是"这个站没什么参数", 不是"出错了"。
func sameAnswer(t *testing.T, js, why string) {
	t.Helper()
	want := urlReadRe.MatchString(js)
	if got := readsURL(js); got != want {
		t.Errorf("%s: 正则说 %v, 前置检查说 %v\n  输入: %q", why, want, got, trunc(js))
	}
}

func trunc(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func TestReadsURLMatchesRegexOnCases(t *testing.T) {
	cases := []struct{ js, why string }{
		{"", "空输入"},
		{"var a = 1;", "什么都没有"},
		{"location.hash", "最常见的写法"},
		{"location.search", "search"},
		{"location.href", "href"},
		{"location . hash", "点号两侧有空格"},
		{"location\n.\nsearch", "点号两侧有换行"},
		{"location\t.\thref", "制表符"},
		{"location.pathname", "读的是别的属性, 不算"},
		{"mylocation.hash", "前面粘着别的词也算 —— 正则这里没有词边界"},
		{"window.location.href", "带前缀"},
		{"new URLSearchParams(x)", "字面量分支"},
		{"getParameterByName('q')", "字面量分支"},
		{"getUrlVar('a')", "可选的 s"},
		{"getUrlVars('a')", "带 s"},
		{"getVars['q']", "getVars"},
		{"parseQuery(x)", "parseQuery"},
		{"queryString.parse(x)", "queryString"},
		{"qs.parse(x)", "qs.parse"},
		{"qs . parse(x)", "qs.parse 带空格"},
		{"tags.parse(x)", "tags 里的 qs 不算 —— 前面是词字符"},
		{"myqs.parse(x)", "myqs 不算"},
		{"_qs.parse(x)", "下划线也是词字符, 不算"},
		{"a qs.parse(x)", "空格隔开, 算"},
		{"中qs.parse(x)", "多字节字符不是词字符, 算"},
		{"qs.stringify(x)", "qs 读的是别的方法, 不算"},
		{"location", "只有 location 没有属性访问"},
		{"location.", "点号后面什么都没有"},
		{"qs", "只有 qs"},
		{"locationlocation.hash", "重叠出现"},
		{"qs.qs.parse(x)", "连着两个 qs"},
	}
	for _, c := range cases {
		sameAnswer(t, c.js, c.why)
	}
}

// 随机输入上的等价性。构造用例只能覆盖想得到的形态,
// 想不到的那些要靠随机去撞。
func TestReadsURLMatchesRegexOnRandomInput(t *testing.T) {
	// 词表里混着命中项、差一点的项、以及纯噪声
	words := []string{
		"location", "hash", "search", "href", "pathname", "qs", "parse",
		"tags", "URLSearchParams", "getUrlVar", "getVars", "queryString",
		"parseQuery", "getParameterByName", "getParam", "x", "_", "9",
		".", " ", "\t", "\n", "\f", "\r", string(rune(11)), "(", ")", "'",
	}
	rng := rand.New(rand.NewSource(20260928))
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		for j := 0; j < 1+rng.Intn(8); j++ {
			b.WriteString(words[rng.Intn(len(words))])
		}
		sameAnswer(t, b.String(), "随机输入")
	}
}

// 真实脚本上的等价性。跑不到文件就跳过。
func TestReadsURLMatchesRegexOnRealScripts(t *testing.T) {
	dir := os.Getenv("RSCAN_FX")
	if dir == "" {
		t.Skip("没给 RSCAN_FX")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	n := 0
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil || len(b) == 0 {
			continue
		}
		js := string(b)
		want := urlReadRe.MatchString(js)
		if got := readsURL(js); got != want {
			t.Errorf("%s: 正则说 %v, 前置检查说 %v", filepath.Base(fp), want, got)
		}
		n++
	}
	t.Logf("在 %d 个真实文件上答案一致", n)
}

// urlReadWords 必须覆盖正则的每一个分支。
//
// 这条是静态检查: 正则里加了新分支却忘了往词表里加词的话,
// 那一整个分支会被前置检查静默挡掉。
func TestEveryRegexBranchHasAWord(t *testing.T) {
	branches := map[string]string{
		"location.hash":         "location",
		"location.search":       "location",
		"location.href":         "location",
		"new URLSearchParams()": "URLSearchParams",
		"getParameterByName(x)": "getParameterByName",
		"getUrlVar(x)":          "getUrlVar",
		"getUrlVars(x)":         "getUrlVar",
		"getVars[x]":            "getVars",
		"parseQuery(x)":         "parseQuery",
		"queryString.parse(x)":  "queryString",
		"a qs.parse(x)":         "qs",
	}
	for sample, word := range branches {
		if !urlReadRe.MatchString(sample) {
			t.Fatalf("样本 %q 本来就不命中正则, 这条用例写错了", sample)
		}
		found := false
		for _, w := range urlReadWords {
			if w == word {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("正则分支 %q 对应的词 %q 不在 urlReadWords 里, 这一整类会被静默挡掉", sample, word)
		}
		if !readsURL(sample) {
			t.Errorf("分支 %q 被前置检查挡掉了", sample)
		}
	}
}
