package crawler

import "testing"

// 配额必须跟着请求预算走。
//
// 原来是写死的 800, 而它的理由写着"防止超大站点把预算吃光" ——
// 一道保护预算的闸门自己不看预算。后果是两头都错:
// 预算调到十万, 采纳的端点数一点不涨, 多出来的预算白放着;
// 预算压到两千, 800 个端点照样把它吃穿。
func TestEndpointBudgetScalesWithRequests(t *testing.T) {
	small := passiveEndpointBudget(2000)
	normal := passiveEndpointBudget(20000)
	large := passiveEndpointBudget(100000)

	if !(small < normal && normal < large) {
		t.Errorf("配额应当随预算单调增长, 实际 %d / %d / %d", small, normal, large)
	}
	// 默认预算下必须够到三千上下。
	//
	// 这个下界是拿一次漏报换来的, 值得把来龙去脉写在这里。
	//
	// 这条断言原来写的是 "normal 不得超过 1200", 理由是"再高预算会被吃穿"。
	// 那个理由建立在 requestsPerEndpoint=14 这个错误的成本基数上, 于是
	// 这个测试非但没防住问题, 反而把问题焊死了 —— 谁想把配额调回正常值,
	// 都会被它拦下来。一条守卫测试如果守的是错的东西, 比没有还糟。
	//
	// 实测的边际成本是每个端点 0.58 个请求 (某科研站, 配额 50->400,
	// 总请求 853->1056), 不是 14。按真实成本算, 两万预算撑得起几千个端点。
	//
	// 三千这个下界的依据是结果而不是推算: 网页版原来写死 3000,
	// 在 example.com 上扫出 8 条反射型; 换成按 14 推算出的 914 之后,
	// 同一个目标只剩 2 条 —— 丢掉的那几条全部来自只存在于归档里的端点。
	if normal < 3000 {
		t.Errorf("默认预算下配额只有 %d, 低于经验证有效的 3000 —— "+
			"归档里只存在于历史记录中的端点会被挤掉, 那正是出货的地方", normal)
	}
}

// 配额折算出的请求数不能超过预算的四分之一。
//
// 这是整件事的安全边界: 侦察阶段吃光预算的话, 后面的 DOM 检测
// 和浏览器验证一个都跑不了 —— 那才是真正的负优化。
func TestEndpointBudgetLeavesRoomForTheRest(t *testing.T) {
	for _, budget := range []int{2000, 5000, 20000, 50000} {
		n := passiveEndpointBudget(budget)
		cost := n * requestsPerEndpoint
		allowed := budget * endpointSharePercent / 100
		// 下界兜底的情况除外: 预算太小时配额已经压到最低, 再低就没意义了
		if n > minPassiveEndpoints && cost > allowed {
			t.Errorf("预算 %d: 配额 %d 折合 %d 个请求, 超过了允许的 %d",
				budget, n, cost, allowed)
		}
	}
}

// 上下界要生效。
func TestEndpointBudgetBounds(t *testing.T) {
	if got := passiveEndpointBudget(1); got != minPassiveEndpoints {
		t.Errorf("极小预算应当落到下界 %d, 实际 %d", minPassiveEndpoints, got)
	}
	if got := passiveEndpointBudget(10000000); got != maxPassiveEndpointsCap {
		t.Errorf("极大预算应当落到上界 %d, 实际 %d", maxPassiveEndpointsCap, got)
	}
	// 没有预算限制时用上界
	if got := passiveEndpointBudget(0); got != maxPassiveEndpointsCap {
		t.Errorf("预算为 0 (不限) 时应当用上界, 实际 %d", got)
	}
	if got := passiveEndpointBudget(-5); got != maxPassiveEndpointsCap {
		t.Errorf("负预算应当按不限处理, 实际 %d", got)
	}
}

// 显式指定的配额要优先于推算。
//
// 使用者手动定了数字就该听他的 —— 自动推算是默认行为, 不是强制。
func TestExplicitLimitWins(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 7

	var raw []string
	for i := 0; i < 30; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	_, st := c.AbsorbPassive(raw)
	if st.Endpoints != 7 {
		t.Errorf("显式配额 7 应当被遵守, 实际采纳 %d 个", st.Endpoints)
	}
}
