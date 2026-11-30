package scanner

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
)

// DOM 检测候选参数名的排序与内存上限用例。
//
// buildSlots 每页只取前 12 个名字 (dedupeNames 的 limit)。原来 BuildDOMTargets 把
// "页面自身 + 页面脚本 + 全站全部名字 (ASCII 排序)" 原样拷进每个目标:
// 一是排在前 12 个之后的名字永远用不上, 却要为每个页面各存一份
// (实测 8.5k 个页面 x 3k 个名字, 堆多出 442MB); 二是前 12 个是字母表最靠前的,
// 跟"该先测谁"没有关系, 而内置的 q、url、redirect 这些兜底名字排在最后, 永远轮不到。

func dnPage(i int) string { return fmt.Sprintf("https://a.example.com/p%d", i) }

func dnPoint(page, name string) *model.InjectionPoint {
	return &model.InjectionPoint{
		Base:     &model.Request{Method: http.MethodGet, URL: page, BodyKind: model.BodyNone},
		Location: model.LocQuery, Name: name,
	}
}

func dnTarget(t *testing.T, ts []DOMTarget, page string) DOMTarget {
	t.Helper()
	for _, x := range ts {
		if x.URL == page {
			return x
		}
	}
	t.Fatalf("没有页面 %s 的目标", page)
	return DOMTarget{}
}

// dnQueryNames 是 DOM 检测真正会探测的名字: 走跟正式流程一样的 buildSlots。
func dnQueryNames(target DOMTarget) []string {
	var out []string
	for _, s := range buildSlots(target, "xqtest01", maxDOMParamsPerPage) {
		if s.kind == slotQuery {
			out = append(out, s.param)
		}
	}
	return out
}

func dnIndex(names []string, want string) int {
	for i, n := range names {
		if n == want {
			return i
		}
	}
	return -1
}

// 每个目标保留的名字数要比 dedupeNames 实际取的 12 个宽裕, 否则截断会改变结果。
func TestDOMTargetKeepCoversSlotLimit(t *testing.T) {
	if domTargetParamKeep < maxDOMParamsPerPage*2 {
		t.Errorf("每个目标只留 %d 个名字, 而每页要取 %d 个: 页面 URL 自带的名字会占掉一部分, 余量不够",
			domTargetParamKeep, maxDOMParamsPerPage)
	}
}

// 证明截断保持行为: 随机输入上, 截断前后 dedupeNames 取出的前 12 个完全一样。
//
// 这是内存上限成立的前提。dedupeNames 先放页面 URL 自带的名字 (至多 12 个),
// 再依次放清单里没出现过的名字, 直到取满 12 个。清单去重之后的前 K 个 (K >= 12)
// 里, 至多有 (URL 自带的个数) 个已经被放过, 所以永远还剩够用的 —— 后面的名字
// 一个都轮不到。这里用随机输入把这个推理压一遍, 特别照顾重名、空白、URL 自带名字
// 与清单重叠的情况。
func TestTruncationKeepsFirstTwelveIdentical(t *testing.T) {
	rng := rand.New(rand.NewSource(20240607))
	universe := make([]string, 300)
	for i := range universe {
		universe[i] = fmt.Sprintf("n%03d", i)
	}
	pick := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			switch r := rng.Intn(20); {
			case r == 0:
				out[i] = ""
			case r == 1:
				out[i] = "  " + universe[rng.Intn(len(universe))] + " " // 带空白的同名
			default:
				out[i] = universe[rng.Intn(len(universe))]
			}
		}
		return out
	}
	const huge = 1 << 30
	for iter := 0; iter < 3000; iter++ {
		own, mined, globals := pick(rng.Intn(16)), pick(rng.Intn(120)), pick(rng.Intn(600))
		// 页面 URL 自带的名字: 0~14 个, 一部分和清单重叠
		q := url.Values{}
		for _, n := range pick(rng.Intn(15)) {
			if n = strings.TrimSpace(n); n != "" {
				q.Set(n, "1")
			}
		}
		page := "https://a.example.com/p?" + q.Encode()

		full := mergeDOMNames(own, mined, globals, huge)
		want := dedupeNames(page, full, maxDOMParamsPerPage)
		for _, keep := range []int{maxDOMParamsPerPage, 24, domTargetParamKeep} {
			got := dedupeNames(page, mergeDOMNames(own, mined, globals, keep), maxDOMParamsPerPage)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("第 %d 组输入, 保留 %d 个时前 12 个变了:\n  截断前 %v\n  截断后 %v\n  页面 %s",
					iter, keep, want, got, page)
			}
		}
		// 合并本身也不改变结果: 跟"三段原样首尾相接"取出的前 12 个一样
		raw := append(append(append([]string{}, own...), mined...), globals...)
		if base := dedupeNames(page, raw, maxDOMParamsPerPage); strings.Join(base, ",") != strings.Join(want, ",") {
			t.Fatalf("第 %d 组输入, 去重合并改变了结果:\n  原样 %v\n  合并 %v", iter, base, want)
		}
	}
}

// 每个目标存的名字有上限, 不随全站名字数增长。
func TestBuildDOMTargetsBoundsPerTargetNames(t *testing.T) {
	const pages, names = 400, 3000
	jsParams := map[string][]string{}
	var pageList []string
	for i := 0; i < pages; i++ {
		p := dnPage(i)
		pageList = append(pageList, p)
		var ns []string
		for j := 0; j < 8; j++ {
			ns = append(ns, fmt.Sprintf("gname%04d", (i*8+j)%names))
		}
		jsParams[p] = ns
	}
	// 第一个页面上再挂满 3000 个名字, 全站名字池就有 3000 个
	for j := 0; j < names; j++ {
		jsParams[dnPage(0)] = append(jsParams[dnPage(0)], fmt.Sprintf("gname%04d", j))
	}

	targets := BuildDOMTargets(pageList, nil, jsParams, nil)
	if len(targets) != pages {
		t.Fatalf("应当有 %d 个目标, 实际 %d", pages, len(targets))
	}
	total := 0
	for _, tg := range targets {
		if len(tg.Params) > domTargetParamKeep {
			t.Fatalf("%s 存了 %d 个名字, 超过上限 %d", tg.URL, len(tg.Params), domTargetParamKeep)
		}
		total += len(tg.Params)
	}
	if total > pages*domTargetParamKeep {
		t.Errorf("全部目标共存了 %d 个名字, 超过 %d x %d", total, pages, domTargetParamKeep)
	}
}

// 排序: 页面自身 > 页面脚本里挖的 (保持传进来的顺序, 不再按字母重排) > 全站名字。
func TestBuildDOMTargetsPageOwnThenPageMinedInGivenOrder(t *testing.T) {
	page := dnPage(1)
	mined := []string{"zz_last_alpha", "mm_middle", "aa_first_alpha"} // 故意不按字母, 这是挖掘时排好的名次
	targets := BuildDOMTargets([]string{page},
		[]*model.InjectionPoint{dnPoint(page, "own_b"), dnPoint(page, "own_a")},
		map[string][]string{page: mined}, nil)
	got := dnTarget(t, targets, page).Params

	want := []string{"own_a", "own_b", "zz_last_alpha", "mm_middle", "aa_first_alpha"}
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("前 %d 位应是 %v, 实际 %v", len(want), want, got)
		}
	}
}

// 全站名字: 认得出的高价值名字 (分数高的) 排前面, 同分按出现在多少个页面上排,
// 站点自造的名字排在它们后面, 也按出现页数。
func TestBuildDOMTargetsGlobalsRankedByScoreThenFrequency(t *testing.T) {
	var pages []string
	jsParams := map[string][]string{}
	add := func(name string, onPages int) {
		for i := 0; i < onPages; i++ {
			p := dnPage(i)
			jsParams[p] = append(jsParams[p], name)
		}
	}
	for i := 0; i < 100; i++ {
		pages = append(pages, dnPage(i))
	}
	add("zzz_site", 100) // 自造名字, 出现最多
	add("lang", 50)      // 模板类 (4 分)
	add("url", 10)       // 地址类 (5 分)
	add("q", 1)          // 回显类 (6 分), 出现最少
	add("aaa_site", 2)   // 自造名字

	// 找一个不带这些名字的页面: 它只能靠全站名字
	bare := "https://a.example.com/bare"
	targets := BuildDOMTargets(append(pages, bare), nil, jsParams, nil)
	got := dnTarget(t, targets, bare).Params

	want := []string{"q", "url", "lang", "zzz_site", "aaa_site"}
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("全站名字的顺序应是 %v, 实际前几位 %v", want, got[:min(len(got), 8)])
		}
	}
}

// 页面脚本里挖到的站点自造名字, 不会被全站的高价值名字或内置兜底名字挤掉
// (用户最初那个真漏洞的参数 centerLatitude 就是这一类)。
func TestBuildDOMTargetsPageMinedSiteNamesNeverDisplaced(t *testing.T) {
	page := dnPage(0)
	var mined []string
	for i := 0; i < maxDOMParamsPerPage; i++ {
		mined = append(mined, fmt.Sprintf("centerLatitude%02d", i))
	}
	jsParams := map[string][]string{page: mined}
	// 别的页面上有一堆高价值的全站名字
	other := dnPage(1)
	jsParams[other] = []string{"q", "url", "redirect", "next", "callback", "lang", "search"}

	targets := BuildDOMTargets([]string{page, other}, nil, jsParams, nil)
	got := dnQueryNames(dnTarget(t, targets, page))
	if len(got) != maxDOMParamsPerPage {
		t.Fatalf("应当取满 %d 个, 实际 %d: %v", maxDOMParamsPerPage, len(got), got)
	}
	for i, m := range mined {
		if got[i] != m {
			t.Fatalf("第 %d 位应是页面自己的 %s, 实际 %s (%v)", i, m, got[i], got)
		}
	}
}

// 控制用例: 名字不多时 (不到 12 个), 探测的名字集合跟原来完全一样 —— 页面自身、
// 页面脚本、全站名字全在, 内置兜底名字补满, 顺序变了但一个没多一个没少。
func TestBuildDOMTargetsSmallInputsKeepTheSameSet(t *testing.T) {
	page, other := dnPage(0), dnPage(1)
	targets := BuildDOMTargets([]string{page, other},
		[]*model.InjectionPoint{dnPoint(page, "own1"), dnPoint(other, "other_own")},
		map[string][]string{page: {"mined1"}, other: {"mined_other"}}, nil)

	got := map[string]bool{}
	for _, n := range dnQueryNames(dnTarget(t, targets, page)) {
		got[n] = true
	}
	// 原来: own1, mined1, 全站名字 (字母序: mined1 mined_other other_own own1), 然后兜底名字补满 12 个
	base := dedupeNames(page, []string{"own1", "mined1", "mined1", "mined_other", "other_own", "own1"}, maxDOMParamsPerPage)
	if len(base) != len(got) {
		t.Fatalf("个数变了: 原来 %d, 现在 %d", len(base), len(got))
	}
	for _, n := range base {
		if !got[n] {
			t.Errorf("原来会探测的 %s 现在没有了: %v", n, got)
		}
	}
}

// 真实站点 (isale.land.example.com) 公共脚本里的 URL 字面量: 59 个 ?name=, 上限 32 个,
// returnUrl 和 url 都排在第 33 位之后, 原来直接被丢掉 (即便没丢, ASCII 排序后也在 12 个之外),
// DOM 检测永远不会去试这两个跳转类参数。现在必须落在前 12 个里。
//
// 摘录文件在 crawler/testdata, 是从 292KB 原文里按同一条规则摘出的全部字面量。
func TestRealCommonJSReturnUrlAndUrlAreProbed(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "crawler", "testdata", "urlparams_common_excerpt.js"))
	if err != nil {
		t.Fatalf("读不到样本: %v", err)
	}
	mined := crawler.MineParamNames(string(b))
	page := "https://isale.land.example.com/iSale/Map"
	targets := BuildDOMTargets([]string{page}, nil, map[string][]string{page: mined}, nil)
	got := dnQueryNames(targets[0])

	if len(got) != maxDOMParamsPerPage {
		t.Errorf("上限不该变: 期望 %d 个, 实际 %d", maxDOMParamsPerPage, len(got))
	}
	for _, want := range []string{"returnUrl", "url"} {
		if dnIndex(got, want) < 0 {
			t.Errorf("%s 不在 DOM 检测的前 %d 个名字里: %v", want, maxDOMParamsPerPage, got)
		}
	}
	// 站点自造的名字仍占着大部分名额 (SYMap、sy_xpos 这一类), 没有被高价值名字清空
	site := 0
	for _, n := range got {
		if strings.HasPrefix(n, "SY") || strings.HasPrefix(n, "sy_") {
			site++
		}
	}
	if site < 5 {
		t.Errorf("站点自造的名字只剩 %d 个, 被挤得太狠: %v", site, got)
	}
}
