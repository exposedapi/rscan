package crawler

import "testing"

// 归档配额丢掉多少必须记下来。
//
// 这道上限是实测里覆盖面损失最大的一处: 某科研站 归并出 2159 个不同端点,
// 800 的配额只留了三分之一。而它和页数/深度那两道不一样 ——
// 被丢掉的端点连注入点都不会登记, 那部分资产整个没进过视野。
// 不记下来就没法在结尾如实交代, "未发现漏洞"会被当成"这个站点干净"。
func TestPassiveCapIsRecorded(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 10

	var raw []string
	for i := 0; i < 40; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	_, st := c.AbsorbPassive(raw)

	dropped, limit := c.PassiveCapped()
	if limit != 10 {
		t.Errorf("记下来的配额应当是 10, 实际 %d", limit)
	}
	if dropped <= 0 {
		t.Fatalf("归并出 %d 个端点、配额 10, 应当记下丢掉的个数, 实际 %d", st.Distinct, dropped)
	}
	if got := st.Endpoints + dropped; got != st.Distinct {
		t.Errorf("采纳 %d + 丢弃 %d 应当等于归并出的 %d, 实际 %d",
			st.Endpoints, dropped, st.Distinct, got)
	}
}

// 没被截断时不该记下任何丢弃。
//
// 误报截断的后果是每次扫描结尾都挂一条"你只扫了一部分",
// 久了使用者就不看了, 真截断那次也会被略过。
func TestNoPassiveCapWhenUnderLimit(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 100

	var raw []string
	for i := 0; i < 5; i++ {
		raw = append(raw, fmtURL("p", i, "q"))
	}
	c.AbsorbPassive(raw)

	if dropped, _ := c.PassiveCapped(); dropped != 0 {
		t.Errorf("没超过配额时不该记下丢弃, 实际 %d", dropped)
	}
}
