package passive

import (
	"strings"
	"testing"
)

// SURT 前缀把主机名倒过来写, 这样一个域名和它的全部子域在索引里挨在一起。
func TestCCSURTPrefix(t *testing.T) {
	cases := map[string]string{
		"example.com":      "com,example",
		"blog.example.com": "com,example,blog",
		"example.co.uk":    "uk,co,example",
		"  ITER.ORG  ":     "org,iter",
	}
	for in, want := range cases {
		if got := ccSURTPrefix(in); got != want {
			t.Errorf("ccSURTPrefix(%q) = %q, 期望 %q", in, got, want)
		}
	}
}

// 前缀要能同时盖住域名本身和它的子域。
//
// SURT 里 ')' 是 0x29、',' 是 0x2C, 所以 com,example) 排在 com,example,blog) 前面,
// 两者都以 "com,example" 开头 —— 一个前缀就能圈住整段。
func TestCCSURTPrefixCoversDomainAndSubdomains(t *testing.T) {
	p := ccSURTPrefix("example.com")
	for _, key := range []string{
		"com,example)/",
		"com,example,blog)/mapview/foreignsinglemapview.do?x=1",
		"com,example,sh.game)/bbs/view.html",
	} {
		if !strings.HasPrefix(key, p) {
			t.Errorf("前缀 %q 盖不住 %q", p, key)
		}
	}
	// 相邻但不属于这个域名的不能被圈进来
	for _, key := range []string{"com,exampleblog)/", "com,examplex)/"} {
		if strings.HasPrefix(key, p+")") || strings.HasPrefix(key, p+",") {
			t.Errorf("前缀 %q 误伤了 %q", p, key)
		}
	}
}

func TestCCKeyOf(t *testing.T) {
	line := "com,example,blog)/library/libraryview.do?blogid=x 20240807062522\tcdx-00105.gz\t72437226\t215569\t3"
	if got := ccKeyOf(line); got != "com,example,blog)/library/libraryview.do?blogid=x" {
		t.Errorf("取键错了: %q", got)
	}
	if got := ccKeyOf("没有空格"); got != "没有空格" {
		t.Errorf("没有空格时应原样返回, 实际 %q", got)
	}
}

func TestParseCCBlock(t *testing.T) {
	line := "com,example)/ 20240807062522\tcdx-00105.gz\t72437226\t215569\t3"
	b, ok := parseCCBlock(line)
	if !ok {
		t.Fatal("正常的行解析失败")
	}
	if b.Shard != "cdx-00105.gz" || b.Offset != 72437226 || b.Length != 215569 {
		t.Errorf("解析结果不对: %+v", b)
	}
	// 坏行要认出来, 不能当成 offset=0 的块去取 —— 那会取回一段无关数据
	for _, bad := range []string{
		"字段不够\tcdx-1.gz",
		"key ts\tcdx-1.gz\t不是数字\t100\t1",
		"key ts\tcdx-1.gz\t100\t0\t1", // 长度为零
		"",
	} {
		if _, ok := parseCCBlock(bad); ok {
			t.Errorf("坏行 %q 不该解析成功", bad)
		}
	}
}

// ---------- 块抽样 ----------

func mkBlocks(n int) []ccBlock {
	out := make([]ccBlock, n)
	for i := range out {
		out[i] = ccBlock{Shard: "cdx-0.gz", Offset: int64(i) * 1000, Length: 1000}
	}
	return out
}

// 能全取就全取, 一个不少。
//
// 这一条是整件事的要点。第一版取前 N 个块, example.com 拿回六万条地址
// 看着漂亮, 目标端点一条都没有 —— 索引按 SURT 键排序, 从头连着取
// 只覆盖字母序靠前的那一带。这跟 Wayback 当初 limit= 截断是同一个毛病。
func TestSampleBlocksKeepsAllWhenItFits(t *testing.T) {
	in := mkBlocks(40)
	got := sampleBlocks(in, 250)
	if len(got) != 40 {
		t.Errorf("装得下就该全取, 实际只取了 %d 个", len(got))
	}
	for i := range got {
		if got[i] != in[i] {
			t.Fatalf("第 %d 个不一致", i)
		}
	}
}

// 超出上限时才抽, 而且要铺开抽, 不能取前面一段。
func TestSampleBlocksSpreadsAcrossRange(t *testing.T) {
	in := mkBlocks(1000)
	got := sampleBlocks(in, 10)
	if len(got) != 10 {
		t.Fatalf("应抽 10 个, 实际 %d", len(got))
	}
	// 末尾那一段必须有代表, 否则就是换了个写法的"取前面一段"
	last := got[len(got)-1].Offset
	if last < in[len(in)-1].Offset/2 {
		t.Errorf("最后一个抽样点在 %d, 整个区间到 %d —— 没有铺开",
			last, in[len(in)-1].Offset)
	}
	// 递增且不重复
	for i := 1; i < len(got); i++ {
		if got[i].Offset <= got[i-1].Offset {
			t.Errorf("抽样点没有递增: %d 之后是 %d", got[i-1].Offset, got[i].Offset)
		}
	}
}

func TestSampleBlocksEdgeCases(t *testing.T) {
	if got := sampleBlocks(mkBlocks(5), 0); len(got) != 5 {
		t.Errorf("want<=0 应原样返回, 实际 %d", len(got))
	}
	if got := sampleBlocks(nil, 10); len(got) != 0 {
		t.Errorf("空输入应返回空, 实际 %d", len(got))
	}
}

// ---------- 批次挑选 ----------

func TestSpreadCollectionsGoesBackInTime(t *testing.T) {
	all := []string{
		"CC-MAIN-2026-39", "CC-MAIN-2026-30", "CC-MAIN-2026-18", "CC-MAIN-2026-04",
		"CC-MAIN-2025-51", "CC-MAIN-2025-33", "CC-MAIN-2025-21",
		"CC-MAIN-2024-51", "CC-MAIN-2024-33",
		"CC-MAIN-2023-50",
	}
	got := spreadCollections(all, 3, 1)
	if len(got) != 3 {
		t.Fatalf("应挑 3 期, 实际 %d: %v", len(got), got)
	}
	if got[0] != "CC-MAIN-2026-39" {
		t.Errorf("第一期该是最新的, 实际 %s", got[0])
	}
	// 三期必须落在三个不同年份 —— 只取最近几期正是要避免的事
	years := map[int]bool{}
	for _, c := range got {
		years[ccYearOf(c)] = true
	}
	if len(years) != 3 {
		t.Errorf("三期应跨三个年份, 实际 %v (%v)", years, got)
	}
}

// 每年取那一年最新的一期。
func TestSpreadCollectionsPicksNewestOfEachYear(t *testing.T) {
	all := []string{
		"CC-MAIN-2026-39", "CC-MAIN-2026-04",
		"CC-MAIN-2025-51", "CC-MAIN-2025-10",
	}
	got := spreadCollections(all, 2, 1)
	if len(got) != 2 || got[1] != "CC-MAIN-2025-51" {
		t.Errorf("第二期应是 2025 年最新的 CC-MAIN-2025-51, 实际 %v", got)
	}
}

func TestSpreadCollectionsEdgeCases(t *testing.T) {
	if got := spreadCollections(nil, 3, 1); got != nil {
		t.Errorf("空输入应返回 nil, 实际 %v", got)
	}
	if got := spreadCollections([]string{"CC-MAIN-2026-39"}, 3, 1); len(got) != 1 {
		t.Errorf("只有一期时就返回这一期, 实际 %v", got)
	}
	// 名字不合规时不能崩, 退回取前几个
	if got := spreadCollections([]string{"坏名字", "也坏", "还坏", "更坏"}, 2, 1); len(got) != 2 {
		t.Errorf("名字不合规时应退回取前 N 个, 实际 %v", got)
	}
}

func TestCCYearOf(t *testing.T) {
	if got := ccYearOf("CC-MAIN-2026-39"); got != 2026 {
		t.Errorf("取年份错了: %d", got)
	}
	for _, bad := range []string{"CC-MAIN", "", "CC-MAIN-abcd-39"} {
		if got := ccYearOf(bad); got != 0 {
			t.Errorf("%q 应返回 0, 实际 %d", bad, got)
		}
	}
}

// 配额之间的关系要站得住: 单期上限不能超过总上限。
func TestCCBlockQuotasAreConsistent(t *testing.T) {
	if ccMaxBlocks > ccMaxBlocksTotal {
		t.Errorf("单期上限 %d 超过了总上限 %d", ccMaxBlocks, ccMaxBlocksTotal)
	}
	if ccMaxListed < ccMaxBlocks {
		t.Errorf("候选名单上限 %d 小于下载上限 %d —— 名单先截断的话, "+
			"抽样只抽得到前面那一段", ccMaxListed, ccMaxBlocks)
	}
	// 实测 example.com 在 2024 年那期占 158 个块, 单期上限要容得下
	const measuredBiggest = 158
	if ccMaxBlocks < measuredBiggest {
		t.Errorf("单期上限 %d 容不下实测最大的域名 (%d 个块), 会退回抽样",
			ccMaxBlocks, measuredBiggest)
	}
}
