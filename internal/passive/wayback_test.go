package passive

import (
	"testing"
)

// 抽样必须铺满整个键空间, 这是这次改动的全部意义所在。
//
// 背景是一次实测失败: 扫 example.com 时 Wayback 的 limit=60000 查询稳定返回 504,
// 那个源一条都没拿回来; 而它是历史地址的主力来源。退一步说, 即便那条查询成功了,
// CDX 也是按 urlkey 字母序返回的, 取前 N 条等于把样本全押在字母表开头 ——
// 实测 blog.example.com 取前两万条, 全部卡在 %22 开头的韩文标题上,
// 连 /mapview/ 这种真实功能目录都没轮到。
//
// 所以这里要守的不是"取到了多少页", 而是"取到的页是不是铺开的"。
func TestSamplePagesSpansWholeKeyspace(t *testing.T) {
	const pages = 40472 // 实测 *.example.com/* 的页数
	got := samplePages(pages, waybackPageSamples)

	if len(got) != waybackPageSamples {
		t.Fatalf("应当抽 %d 页, 实际 %d 页", waybackPageSamples, len(got))
	}
	if got[0] != 0 {
		t.Errorf("第一页应当从 0 开始, 实际 %d", got[0])
	}

	// 最后一个样本要落在键空间的尾部区域。这条直接对着老行为:
	// 按字母序截断时, 样本永远到不了后半段。
	last := got[len(got)-1]
	if last < pages*3/4 {
		t.Errorf("最后一个样本 %d 落在 %d 页的前四分之三里, 没有覆盖到尾部", last, pages)
	}

	// 样本要单调递增且互不重复, 否则等于白抽。
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("样本没有严格递增: 第 %d 个是 %d, 前一个是 %d", i, got[i], got[i-1])
		}
	}
	for _, p := range got {
		if p < 0 || p >= pages {
			t.Errorf("样本 %d 越出了 [0, %d) 的范围", p, pages)
		}
	}
}

// 页数不多时要全取, 不能因为抽样反而比原来拿得少。
func TestSamplePagesTakesAllWhenFew(t *testing.T) {
	for _, pages := range []int{1, 5, waybackPageSamples} {
		got := samplePages(pages, waybackPageSamples)
		if len(got) != pages {
			t.Errorf("%d 页时应当全取, 实际取了 %d 页", pages, len(got))
		}
		for i, p := range got {
			if p != i {
				t.Errorf("%d 页全取时第 %d 个应当是 %d, 实际 %d", pages, i, i, p)
			}
		}
	}
}

// 退化输入不能让抽样算出越界页号或者陷进死循环。
func TestSamplePagesHandlesDegenerateInput(t *testing.T) {
	cases := []struct{ pages, want int }{
		{0, 24}, {-1, 24}, {100, 0}, {100, -3}, {0, 0},
	}
	for _, c := range cases {
		if got := samplePages(c.pages, c.want); len(got) != 0 {
			t.Errorf("pages=%d want=%d 应当返回空, 实际 %v", c.pages, c.want, got)
		}
	}
}

// 步长不能因为整数除法退化成 0 —— 那会让所有样本挤在第 0 页,
// 表面上抽了 24 页, 实际只看了一页。
func TestSamplePagesNeverCollapsesToOnePage(t *testing.T) {
	// 页数只比抽样数多一点点的时候最容易踩到这个坑
	for pages := waybackPageSamples + 1; pages < waybackPageSamples*3; pages++ {
		got := samplePages(pages, waybackPageSamples)
		if len(got) < 2 {
			t.Fatalf("%d 页时只抽出了 %d 个样本", pages, len(got))
		}
		distinct := map[int]bool{}
		for _, p := range got {
			distinct[p] = true
		}
		if len(distinct) != len(got) {
			t.Errorf("%d 页时抽出了重复页号: %v", pages, got)
		}
	}
}

// 取页地址必须带上分页参数, 并且只取这一页里的一小段。
//
// limit 在这里的含义和改动之前完全不同, 别把两者搞混: 原来是"整个源只发一次查询,
// 取前 N 条", 那是按字母序截断, 样本全压在键空间开头; 现在是"每一页只取前 M 条",
// 页号本身已经铺开了, 每页少取正是为了把行数预算摊到更多页上。
// 所以这里要守的是 limit 等于每页配额, 而不是等于整个源的配额。
func TestWaybackPageURLShape(t *testing.T) {
	u := waybackPageURL("*.example.com/*", 17)
	for _, must := range []string{
		"page=17", "collapse=urlkey", "fl=original", "output=text",
		"limit=" + itoa(waybackRowsPerPage),
	} {
		if !contains(u, must) {
			t.Errorf("取页地址缺少 %q: %s", must, u)
		}
	}
	if contains(u, "limit="+itoa(maxPerSource)) {
		t.Errorf("每页不该按整个源的配额取, 那会让抽样退回字母序截断: %s", u)
	}
	// 范围里的 * 和 / 必须转义, 否则会被当成查询串的一部分截断
	if contains(u, "url=*.example.com/*") {
		t.Errorf("范围参数没有转义: %s", u)
	}
}

// 每页配额乘以页数不能超过单源上限, 否则抽样会被行数上限提前掐断,
// 后面几页白取 —— 那等于又退回只看键空间前半段。
func TestPageQuotaFillsButDoesNotOverrunSourceCap(t *testing.T) {
	total := waybackRowsPerPage * waybackPageSamples
	if total > maxPerSource {
		t.Errorf("%d 页 x 每页 %d 行 = %d, 超过单源上限 %d",
			waybackPageSamples, waybackRowsPerPage, total, maxPerSource)
	}
	if waybackRowsPerPage <= 0 {
		t.Fatalf("每页配额必须为正, 实际 %d", waybackRowsPerPage)
	}
	// 配额太小的话一页取不到几条, 抽样就变成了只看每页的开头
	if waybackRowsPerPage < 100 {
		t.Errorf("每页配额 %d 太小, 抽样会退化成只看各页开头", waybackRowsPerPage)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
