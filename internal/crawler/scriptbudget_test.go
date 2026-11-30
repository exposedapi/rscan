package crawler

import (
	"testing"

	"github.com/r1s1226/rscan/internal/config"
)

func budgetCrawler(t *testing.T, maxReq int) *Crawler {
	t.Helper()
	cfg := config.Default()
	cfg.MaxRequests = maxReq
	return &Crawler{cfg: cfg}
}

// 闸门必须跟着预算走, 这是整件事的起点。
//
// 原来的上限是写死的八, 理由写着"防止下载脚本把预算耗光" ——
// 一道本该保护预算的闸门, 自己却不看预算有多大。
// 跟归档端点配额当初那个毛病一模一样。
func TestScriptBudgetFollowsRequestBudget(t *testing.T) {
	cases := []struct {
		budget int
		want   int
	}{
		{0, maxDistinctScripts},       // 不限预算
		{-1, maxDistinctScripts},      // 同上
		{100, minDistinctScripts},     // 小预算也要保底
		{20000, 600},                  // 旧的默认预算
		{60000, 1800},                 // 现在的默认预算
		{1000000, maxDistinctScripts}, // 超大预算撞上界
	}
	// 上界那一档用常量算, 不写死数字。
	//
	// 原来这里写的是 {100000, 2000} —— 2000 是当时的 maxDistinctScripts。
	// 上界提到 5000 之后这条就红了, 而代码其实是对的: 十万预算推出 3000,
	// 既没撞上界也没算错。断言里混进"当时的上界"这种会跟着改的数,
	// 等于给每次调参埋一个假警报。
	// 取一个明确超过上界的预算, 不去踩整数除法的舍入边界。
	cases = append(cases, struct {
		budget int
		want   int
	}{maxDistinctScripts * 1000 / scriptSharePermille * 2, maxDistinctScripts})

	for _, c := range cases {
		if got := distinctScriptBudget(c.budget); got != c.want {
			t.Errorf("预算 %d: 配额 %d, 期望 %d", c.budget, got, c.want)
		}
	}
}

// 默认预算下的配额必须显著高于真实站点的脚本数, 否则等于没放开。
//
// 实测八个站点首页的同源脚本: 最多的 某科研站 二十五个, 合计五十三个。
func TestDefaultBudgetCoversRealSites(t *testing.T) {
	const measuredBiggestSite = 25
	const measuredEightSitesTotal = 53
	got := distinctScriptBudget(config.Default().MaxRequests)
	if got < measuredEightSitesTotal*4 {
		t.Errorf("默认配额 %d 太紧: 实测八个站点首页同源脚本合计就有 %d 个, "+
			"最大的单站 %d 个, 配额该留出数量级的余量",
			got, measuredEightSitesTotal, measuredBiggestSite)
	}
}

// 单页闸门必须容得下实测里最大的页面, 否则 SPA 还是读不全。
//
// 单页应用整站可能只有一个 index.html 加载三四十个分包, 页面数不够,
// "跨页面慢慢补齐"这条退路根本不存在。
func TestPerPageCapCoversBiggestMeasuredPage(t *testing.T) {
	const measuredBiggestPage = 25
	if maxNewScriptsPerPage <= measuredBiggestPage {
		t.Errorf("单页上限 %d 容不下实测最大页面的 %d 个同源脚本",
			maxNewScriptsPerPage, measuredBiggestPage)
	}
}

// 额度按脚本扣, 扣完就不再放行。
func TestScriptSlotStopsAtLimit(t *testing.T) {
	c := budgetCrawler(t, 100) // 配额 = minDistinctScripts
	limit := minDistinctScripts

	for i := 0; i < limit; i++ {
		if !c.takeScriptSlot(srcName(i)) {
			t.Fatalf("第 %d 个就被拒了, 配额是 %d", i+1, limit)
		}
	}
	if c.takeScriptSlot(srcName(limit)) {
		t.Error("超出配额还在放行")
	}
	fetched, overQuota, unread, got := c.ScriptBudget()
	if fetched != limit || got != limit {
		t.Errorf("用量 %d/%d, 期望 %d/%d", fetched, got, limit, limit)
	}
	if overQuota != 1 {
		t.Errorf("撞配额的脚本数 %d, 期望 1", overQuota)
	}
	if unread != 0 {
		t.Errorf("撞配额不该记成'抓不下来', 实际 %d", unread)
	}
}

// 同一个脚本被多个页面引用而撞上配额时, 只能算挡掉了一个。
//
// 数字虚高等于没有数字: 报"挡掉 400 个"会让人以为站点大得离谱,
// 实际可能只是同一个 bundle 被四百个页面引用。
func TestDroppedScriptsCountDistinctURLs(t *testing.T) {
	c := budgetCrawler(t, 100)
	for i := 0; i < minDistinctScripts; i++ {
		c.takeScriptSlot(srcName(i))
	}
	for i := 0; i < 50; i++ {
		c.takeScriptSlot("https://ex.com/same-bundle.js")
	}
	if _, overQuota, _, _ := c.ScriptBudget(); overQuota != 1 {
		t.Errorf("同一个脚本被挡 50 次应记 1 个, 实际 %d", overQuota)
	}
}

// 没抓过脚本时也要能报出配额, 不能返回零。
func TestScriptBudgetReportsLimitBeforeAnyFetch(t *testing.T) {
	c := budgetCrawler(t, 20000)
	fetched, overQuota, unread, limit := c.ScriptBudget()
	if fetched != 0 || overQuota != 0 || unread != 0 {
		t.Errorf("还没抓就有用量: %d/%d/%d", fetched, overQuota, unread)
	}
	if limit != distinctScriptBudget(20000) {
		t.Errorf("配额报成 %d, 期望 %d", limit, distinctScriptBudget(20000))
	}
}

// 配额只该放宽, 不该收紧: 新配额在任何预算下都不能低于原来那个写死的八。
//
// 这条是防负优化的底线。改动的初衷是"八太小", 要是哪天调参把某一档
// 调到了八以下, 那就是把当初要解决的问题又造了回来。
func TestNewBudgetNeverTighterThanOldHardcodedCap(t *testing.T) {
	const oldHardcoded = 8
	for _, b := range []int{-1, 0, 1, 10, 100, 500, 2000, 20000, 100000} {
		if got := distinctScriptBudget(b); got < oldHardcoded {
			t.Errorf("预算 %d 下配额 %d, 低于原来写死的 %d —— 这是负优化", b, got, oldHardcoded)
		}
	}
}

func srcName(i int) string {
	return "https://ex.com/s" + itoaSmall(i) + ".js"
}

func itoaSmall(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// 抓失败不能按"挖到了, 结果是空"缓存。
//
// 原来失败也照写缓存, 下一个页面查到"有这条记录、内容为空"就直接跳过 ——
// 一次超时让整轮扫描对这个打包产物永久失明, 而且没有任何提示。
// 脚本是端点的主要藏身处, 丢一个丢的是一整片视野, 不是一个地址。
func TestFailedScriptIsRetriedNotCachedAsEmpty(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	const src = "https://ex.com/app.js"

	c.takeScriptSlot(src)
	c.noteScriptFailure(src)

	if _, cached := c.scriptMined[src]; cached {
		t.Fatal("第一次失败就写进了缓存, 这个脚本再也不会被重试")
	}
	if _, _, unread, _ := c.ScriptBudget(); unread != 0 {
		t.Errorf("还能再试的脚本不该算进'没读到', 实际 %d", unread)
	}
}

// 但也不能无限重试: 一个始终打不开的脚本被几十个页面引用时,
// 每页都试一遍就是几十个白费的请求。
func TestFailedScriptStopsAfterRetryCap(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	const src = "https://ex.com/dead.js"

	for i := 0; i < scriptRetryCap; i++ {
		c.takeScriptSlot(src)
		c.noteScriptFailure(src)
	}
	if _, cached := c.scriptMined[src]; !cached {
		t.Errorf("试满 %d 次还在重试, 会把预算空耗掉", scriptRetryCap)
	}
	if _, quota, unread, _ := c.ScriptBudget(); unread != 1 || quota != 0 {
		t.Errorf("抓不下来要记进 unread 而不是配额: 配额 %d, 没读到 %d", quota, unread)
	}
}

// 额度代表"读到了一个脚本"。没读到就该退还, 否则一批瞬时失败
// 就能把配额空耗掉, 后面真能读的脚本反而没额度了。
func TestFailedFetchRefundsItsSlot(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}

	c.takeScriptSlot("https://ex.com/a.js")
	c.takeScriptSlot("https://ex.com/b.js")
	if used, _, _, _ := c.ScriptBudget(); used != 2 {
		t.Fatalf("申请两个额度后用量是 %d", used)
	}
	c.noteScriptFailure("https://ex.com/b.js")
	if used, _, _, _ := c.ScriptBudget(); used != 1 {
		t.Errorf("失败没退还额度, 用量仍是 %d", used)
	}
}

// 退还不能把用量退成负数。
func TestRefundNeverGoesNegative(t *testing.T) {
	c := budgetCrawler(t, 20000)
	c.scriptMined = map[string][]string{}
	for i := 0; i < 5; i++ {
		c.noteScriptFailure("https://ex.com/x.js")
	}
	if used, _, _, _ := c.ScriptBudget(); used < 0 {
		t.Errorf("用量退成了负数: %d", used)
	}
}

// 失败退还额度后, 先前没轮到的脚本可能后来轮到了。
// 它不能同时算在"没读到"和"读到了"里, 否则报出来的数字虚高。
func TestScriptLeavesOverQuotaListOnceFetched(t *testing.T) {
	c := budgetCrawler(t, 100)
	c.scriptMined = map[string][]string{}
	limit := minDistinctScripts

	for i := 0; i < limit; i++ {
		c.takeScriptSlot(srcName(i))
	}
	const late = "https://ex.com/late.js"
	if c.takeScriptSlot(late) {
		t.Fatal("配额已满却放行了")
	}
	if _, quota, _, _ := c.ScriptBudget(); quota != 1 {
		t.Fatalf("撞配额应记 1 个, 实际 %d", quota)
	}

	// 有一个脚本抓失败, 退还了额度, 于是刚才那个轮到了。
	c.noteScriptFailure(srcName(0))
	if !c.takeScriptSlot(late) {
		t.Fatal("额度退还后仍然不放行")
	}
	if _, quota, _, _ := c.ScriptBudget(); quota != 0 {
		t.Errorf("已经读到的脚本还挂在'撞配额'名单里, 数字虚高: %d", quota)
	}
}
