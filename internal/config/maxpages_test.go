package config

import "testing"

// 页数上限不该比请求预算还先卡住。
//
// 实测 某科研站 深度 3: 89 个页面用掉 5491 个请求, 约合每页 62 个,
// 请求绝大多数花在注入点侦察上。按这个比例, 两万的预算在三百二十页左右见底。
// 页面稀疏的站点每页只要 25 个请求, 能撑到七百多页。
//
// 所以页数上限必须高于"预算能支撑的最大页数"这个上沿, 否则在稀疏站点上
// 它会抢先截断, 而使用者调大 --max-requests 却看不到任何变化。
func TestMaxPagesDoesNotBindBeforeRequestBudget(t *testing.T) {
	const sparseRequestsPerPage = 25 // 实测下沿: 页面越稀疏, 预算能撑的页数越多
	cfg := Default()
	reachable := cfg.MaxRequests / sparseRequestsPerPage
	if cfg.MaxPages < reachable {
		t.Errorf("页数上限 %d 低于预算能撑到的 %d 页 (预算 %d / 每页 %d 个请求): "+
			"这会让 --max-requests 调了没用",
			cfg.MaxPages, reachable, cfg.MaxRequests, sparseRequestsPerPage)
	}
}

// 但也不能高到没有底。页数上限存在的意义是挡住日历翻页那种无底洞,
// 取消它等于把这道保险拆了。
func TestMaxPagesStillHasACeiling(t *testing.T) {
	cfg := Default()
	if cfg.MaxPages <= 0 {
		t.Fatalf("页数上限成了 %d, 等于没有上限", cfg.MaxPages)
	}
	if cfg.MaxPages > 100000 {
		t.Errorf("页数上限 %d 大到失去了防失控的意义", cfg.MaxPages)
	}
}

// 只该放宽, 不该收紧。这条是防负优化的底线:
// 哪天有人调参把它调回 500 以下, 当初要解决的问题就又回来了。
func TestMaxPagesNeverTighterThanBefore(t *testing.T) {
	const previousDefault = 500
	if Default().MaxPages < previousDefault {
		t.Errorf("页数上限 %d 低于改动前的 %d —— 这是负优化",
			Default().MaxPages, previousDefault)
	}
}

// 常量和实际默认值必须一致, 免得改了一处忘了另一处。
func TestDefaultUsesTheNamedConstant(t *testing.T) {
	if Default().MaxPages != DefaultMaxPages {
		t.Errorf("Default().MaxPages = %d, 常量是 %d, 两处不一致",
			Default().MaxPages, DefaultMaxPages)
	}
}

// 请求预算只该放宽, 不该收紧。防负优化的底线。
func TestRequestBudgetNeverTighterThanBefore(t *testing.T) {
	const previousDefault = 20000
	if Default().MaxRequests < previousDefault {
		t.Errorf("请求预算 %d 低于改动前的 %d —— 这是负优化",
			Default().MaxRequests, previousDefault)
	}
	if Default().MaxRequests != DefaultMaxRequests {
		t.Errorf("Default().MaxRequests = %d, 常量是 %d, 两处不一致",
			Default().MaxRequests, DefaultMaxRequests)
	}
}

// 预算要够跑完实测里最大的那次扫描。
//
// 实测 example.com: 1502 个页面 + 20584 个注入点的逐参数侦察 +
// 8522 个页面的 DOM 检测。两万的预算在侦察跑完就见底, DOM 那一轮
// 一个请求都没发出去 —— 报告里的 DOM 结论是空的, 而不是"没问题"。
func TestBudgetCoversMeasuredLargestScan(t *testing.T) {
	const (
		measuredPages  = 1502  // 抓取
		measuredPoints = 20584 // 逐参数侦察
		measuredDOM    = 8522  // DOM 检测
	)
	need := measuredPages + measuredPoints + measuredDOM
	if Default().MaxRequests < need {
		t.Errorf("预算 %d 不足以跑完实测最大的一次扫描 (需要约 %d: "+
			"抓取 %d + 侦察 %d + DOM %d)",
			Default().MaxRequests, need, measuredPages, measuredPoints, measuredDOM)
	}
}
