package crawler

import (
	"fmt"
	"strings"
	"testing"
)

// 按端点签名去重时, 拿来比的链接数有上限 dataURLExtraDedupeLinks。
// 窗口之内的去重和原来一模一样; 窗口之外的链接只参与完全相同地址的去重。

// windowPage 造一页: filler 条互不相同的填充链接, 然后一条 /search?q=hello, 再是一个同端点的候选。
func windowPage(filler int) string {
	var b strings.Builder
	b.WriteString("<html><body>")
	for i := 0; i < filler; i++ {
		fmt.Fprintf(&b, `<a href="/f/%s">f</a>`, daName(i))
	}
	b.WriteString(`<a href="/search?q=hello">s</a>`)
	b.WriteString(`<div data-suggest-url="/search?q=v0"></div>`)
	b.WriteString("</body></html>")
	return b.String()
}

// 对照: 窗口最后一个位置上的链接照样能拦住同端点的候选 —— 普通页面上的去重一点没弱。
func TestDataAttrExtraDedupeWorksInsideWindow(t *testing.T) {
	links := linksOf(t, "https://a.com/", windowPage(dataURLExtraDedupeLinks-1))
	if len(links) != dataURLExtraDedupeLinks {
		t.Errorf("窗口内的同端点候选应当被拦住, 期望 %d 条链接, 实际 %d 条", dataURLExtraDedupeLinks, len(links))
	}
	if hasLink(links, "https://a.com/search?q=v0") {
		t.Errorf("同端点的候选不该被收")
	}
}

// 窗口之外的链接不参与签名去重: 这是有意的折中 (换的是超大页面上的开销上限),
// 后果只是多放进来同端点的一两条候选, 受 dataURLExtraCap 约束。
// 同时把窗口大小钉死在 5000: 改它要连注释里的依据一起改。
func TestDataAttrExtraDedupeWindowIsBounded(t *testing.T) {
	if dataURLExtraDedupeLinks != 5000 {
		t.Fatalf("dataURLExtraDedupeLinks 是 %d, 期望 5000", dataURLExtraDedupeLinks)
	}
	links := linksOf(t, "https://a.com/", windowPage(dataURLExtraDedupeLinks))
	if !hasLink(links, "https://a.com/search?q=v0") {
		t.Errorf("窗口之外的同端点链接不再参与签名去重, 候选应当被放进来 (共 %d 条)", len(links))
	}
	if len(links) != dataURLExtraDedupeLinks+2 {
		t.Errorf("期望 %d 条 (填充 + /search?q=hello + 一条候选), 实际 %d 条", dataURLExtraDedupeLinks+2, len(links))
	}
}
