package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/crawler"
)

// 每个 DOM 目标存的参数名个数上限 (内存护栏) 和真实脚本上的前 12 个名字。

// 每个目标存的名字不超过 64 个, 这个数写成字面量: 用 domTargetParamKeep 去比自己,
// 把常量改成 1<<30 照样全绿 (评审员做过这个变异), 护栏就等于没有。
//
// 8.5k 个页面 x 3k 个名字时, 每个目标各拷一份全站名字, 堆多出 442MB —— 上限就是为这个设的。
func TestBuildDOMTargetsPerTargetNamesNeverExceed64(t *testing.T) {
	const pages, names = 300, 3000
	jsParams := map[string][]string{}
	var pageList []string
	for i := 0; i < pages; i++ {
		p := dnPage(i)
		pageList = append(pageList, p)
		jsParams[p] = []string{fmt.Sprintf("own_mined%03d", i)}
	}
	for j := 0; j < names; j++ { // 全站名字池有 3000 个
		jsParams[dnPage(0)] = append(jsParams[dnPage(0)], fmt.Sprintf("gname%04d", j))
	}

	targets := BuildDOMTargets(pageList, nil, jsParams, nil)
	if len(targets) != pages {
		t.Fatalf("应当有 %d 个目标, 实际 %d", pages, len(targets))
	}
	widest := 0
	for _, tg := range targets {
		if len(tg.Params) > 64 {
			t.Fatalf("%s 存了 %d 个名字, 超过 64", tg.URL, len(tg.Params))
		}
		widest = max(widest, len(tg.Params))
	}
	// 上限也不能被悄悄压低: 至少要装得下每页要取的 12 个加上页面自带名字的余量
	if widest < 2*maxDOMParamsPerPage {
		t.Errorf("每个目标最多只存了 %d 个名字, 低于 %d, 页面自带的名字会把要取的 12 个挤掉", widest, 2*maxDOMParamsPerPage)
	}
}

func domFirstTwelve(t *testing.T, page string, mined []string) []string {
	t.Helper()
	targets := BuildDOMTargets([]string{page}, nil, map[string][]string{page: mined}, nil)
	tg := dnTarget(t, targets, page)
	if len(tg.Params) > 64 {
		t.Fatalf("%s 存了 %d 个名字, 超过 64", tg.URL, len(tg.Params))
	}
	return dnQueryNames(tg)
}

// 真实站点 (isale.land.example.com) 公共脚本里的 URL 字面量: 59 个 ?name=, 超过每个脚本 32 个的上限。
//
// DOM 检测每页只取 12 个名字, 取哪 12 个由挖掘时排好的名次决定, 必须满足:
//   - returnUrl 和 url (跳转类参数) 在前 12 个里;
//   - 就是挖掘结果的前 12 个 (页面没有自带参数时), 不被别的名字插队;
//   - 每次都一样 (可复现)。
//
// 基线留下的名字一个不少由 crawler 包的 TestMineParamNamesRealCommonJSExcerptKeepsLegacyNamesAndUrlParams 守。
func TestRealCommonJSExcerptDOMFirstTwelveIsDeterministicAndKeepsUrlParams(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "crawler", "testdata", "urlparams_common_excerpt.js"))
	if err != nil {
		t.Fatalf("读不到样本: %v", err)
	}
	checkCommonJSFirstTwelve(t, string(b))
}

// 整份真实原文 (RSCAN_REAL_DATA 指向的目录里的 common.js, 没给就跳过) 上同样成立。
func TestRealCommonJSFullDOMFirstTwelveIsDeterministicAndKeepsUrlParams(t *testing.T) {
	dir := os.Getenv("RSCAN_REAL_DATA")
	if dir == "" {
		t.Skip("没给 RSCAN_REAL_DATA (真实样本目录), 跳过")
	}
	b, err := os.ReadFile(filepath.Join(dir, "common.js"))
	if err != nil {
		t.Skip(err)
	}
	checkCommonJSFirstTwelve(t, string(b))
}

func checkCommonJSFirstTwelve(t *testing.T, js string) {
	t.Helper()
	mined := crawler.MineParamNames(js)
	if len(mined) < maxDOMParamsPerPage {
		t.Fatalf("样本上挖出的名字不到 %d 个: %v", maxDOMParamsPerPage, mined)
	}
	page := "https://isale.land.example.com/iSale/Map"
	got := domFirstTwelve(t, page, mined)

	if len(got) != maxDOMParamsPerPage {
		t.Fatalf("应取满 %d 个, 实际 %d: %v", maxDOMParamsPerPage, len(got), got)
	}
	for _, want := range []string{"returnUrl", "url"} {
		if dnIndex(got, want) < 0 {
			t.Errorf("%s 不在 DOM 检测的前 %d 个名字里: %v", want, maxDOMParamsPerPage, got)
		}
	}
	if strings.Join(got, ",") != strings.Join(mined[:maxDOMParamsPerPage], ",") {
		t.Errorf("前 %d 个应就是挖掘结果的前 %d 个:\n  DOM %v\n  挖掘 %v", maxDOMParamsPerPage, maxDOMParamsPerPage, got, mined[:maxDOMParamsPerPage])
	}
	// 可复现: 同样的输入, 每次都是同一份前 12 个 (整条链路里没有依赖 map 遍历顺序的地方)
	for i := 0; i < 5; i++ {
		again := domFirstTwelve(t, page, crawler.MineParamNames(js))
		if strings.Join(again, ",") != strings.Join(got, ",") {
			t.Fatalf("第 %d 次的前 12 个不一样:\n  %v\n  %v", i, got, again)
		}
	}
}
