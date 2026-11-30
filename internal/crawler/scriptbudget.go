package crawler

// 脚本挖掘的配额。
//
// 原来只有一道闸门: 每个页面最多抓八个外部脚本。它挡住的不是浪费, 是覆盖面。
//
// 实测八个真实站点首页的同源脚本数: 某科研站 二十五个、某零售站 十七个,
// 其余都在八个以内。也就是说 某科研站 首页有十七个脚本 —— 全站 JS 的将近七成 ——
// 在这道闸门后面, 而省下来的是十七个请求。八个站点的同源脚本加起来总共
// 五十三个, 全部读完的代价还不到默认预算的千分之三。
//
// 这个取舍是反的, 理由有三条:
//
// 一, 脚本是单位请求收益最高的东西。一个打包产物里能挖出几十个端点、
// 上百个参数名, 还有 source map 和惰性分包这两条向下的路。
// 一个普通页面抓回来通常只换到几条链接。
//
// 二, 外部脚本按地址全局缓存, 命中缓存不消耗配额。所以真实成本的上限是
// "全站不同脚本的个数", 不是"页面数乘以每页脚本数"。前者是几十, 后者是几千,
// 按后者来定上限等于按一个根本不会发生的最坏情况收紧。
//
// 三, 最要命的是单页应用: 整站可能只有一个 index.html, 加载三四十个分包。
// 页面数不够, 跨页面补齐的机会就不存在, 第九个往后的脚本永远读不到。
// 而分包恰恰是路由表和接口调用的藏身处。
//
// 所以改成跟归档端点配额一样的做法: 闸门要看预算有多大。
const (
	// scriptSharePercent 是脚本抓取可以占用请求预算的比例, 按千分之几写。
	//
	// 千分之三十, 也就是百分之三。默认预算两万对应六百个不同脚本 ——
	// 比实测里最大的站点还高一个量级, 等于对正常站点完全不设限,
	// 又保留了一道防止异常站点失控的底。
	scriptSharePermille = 30

	// minDistinctScripts 是不看预算也要保证的下限。
	//
	// 预算很小的时候也不该把脚本掐死: 与其抓二十个页面各看三个脚本,
	// 不如抓五个页面把脚本读透, 后者挖出来的端点多得多。
	minDistinctScripts = 60

	// maxDistinctScripts 是绝对上限。
	//
	// 两千个不同脚本已经不是"一个站点"的量级了, 多半是抓进了
	// 带哈希文件名的无限分包, 该停下来了。
	// 上界从 2000 提到 5000, 跟着请求预算一起放宽。
	// 六万预算推算出 1800, 离两千已经很近, 不抬高的话下一次调预算就撞上。
	maxDistinctScripts = 5000

	// maxNewScriptsPerPage 是单个页面最多新抓几个脚本。
	//
	// 这道闸门的作用变了: 不再是总量控制 (那交给全局配额), 而是防止
	// 某一个页面把全局配额一次吃光, 让后面的页面一个脚本都抓不到。
	// 三十二够覆盖实测里最大的页面 (二十五个), 又留着余量。
	//
	// 注意它只数新抓的: 命中缓存的脚本不占额度, 所以同一批打包产物
	// 被几十个页面共同引用时, 这个数不会反复消耗。
	maxNewScriptsPerPage = 32
)

// distinctScriptBudget 按请求预算算出全站最多抓多少个不同脚本。
//
// budget <= 0 表示没有预算限制, 这时用上界。
func distinctScriptBudget(budget int) int {
	if budget <= 0 {
		return maxDistinctScripts
	}
	n := budget * scriptSharePermille / 1000
	if n < minDistinctScripts {
		return minDistinctScripts
	}
	if n > maxDistinctScripts {
		return maxDistinctScripts
	}
	return n
}

// takeScriptSlot 申请一个全局脚本额度。
//
// 只在真要发请求时调用 —— 命中缓存的脚本不该消耗额度, 否则同一批打包产物
// 被几十个页面引用时, 额度会被重复扣掉, 闸门又退回成"每页限量"。
//
// 调用方必须已经持有 c.mu。
func (c *Crawler) takeScriptSlot(src string) bool {
	if c.scriptLimit <= 0 {
		c.scriptLimit = distinctScriptBudget(c.cfg.MaxRequests)
	}
	if c.scriptFetched >= c.scriptLimit {
		// 按地址去重记账。同一个脚本被几十个页面引用时,
		// 挡掉的是一个脚本, 不是几十个 —— 数字虚高等于没有数字。
		if c.scriptOverQuota == nil {
			c.scriptOverQuota = map[string]bool{}
		}
		c.scriptOverQuota[src] = true
		return false
	}
	// 拿到额度就把它从"撞配额"名单里划掉。
	//
	// 失败会退还额度, 所以一个先前没轮到的脚本后面确实可能轮到。
	// 不划掉的话它会同时算在"没读到"和"读到了"里, 报出来的数字虚高。
	delete(c.scriptOverQuota, src)
	c.scriptFetched++
	return true
}

// ScriptBudget 返回脚本抓取的用量, 供扫描结束时如实报告。
//
// 没读到的脚本数必须说出来, 而且要分清原因: 撞配额是"该加预算",
// 抓不下来是"那个文件够不着"。覆盖面打了折而使用者不知道,
// 比覆盖面小本身更糟 —— 他会把这次的结果当成这个资产的全貌。
func (c *Crawler) ScriptBudget() (fetched, overQuota, unread, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	limit = c.scriptLimit
	if limit <= 0 {
		limit = distinctScriptBudget(c.cfg.MaxRequests)
	}
	return c.scriptFetched, len(c.scriptOverQuota), len(c.scriptUnread), limit
}

// scriptRetryCap 是同一个脚本抓失败后还能再试几次。
//
// 二。第一次失败很可能是瞬时的 —— 限速、连接被重置、页面并发抓到一起,
// 这类失败换个页面再试往往就成了。但也不能无限试: 一个始终打不开的脚本
// 被几十个页面引用时, 每页都试一遍就是几十个白费的请求。
// 试满两次还不行就认了, 记进"没读到"的名单, 如实报出来。
const scriptRetryCap = 2

// noteScriptFailure 记下一次抓取失败, 并决定还要不要再试。
//
// 额度要退还: 额度代表"读到了一个脚本", 没读到就不该占着。
// 不退的话, 一批瞬时失败就能把配额空耗掉, 后面真能读的脚本反而没额度了。
//
// 调用方必须已经持有 c.mu。
func (c *Crawler) noteScriptFailure(src string) {
	if c.scriptFails == nil {
		c.scriptFails = map[string]int{}
	}
	c.scriptFails[src]++
	if c.scriptFetched > 0 {
		c.scriptFetched-- // 退还额度
	}
	if c.scriptFails[src] >= scriptRetryCap {
		// 试到头了。落成空结果, 之后的页面直接命中缓存跳过,
		// 同时记进"没读到"的名单 —— 这个数必须报出来, 不能咽下去。
		c.scriptMined[src] = nil
		if c.scriptUnread == nil {
			c.scriptUnread = map[string]bool{}
		}
		c.scriptUnread[src] = true
	}
}
