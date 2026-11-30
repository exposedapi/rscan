package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 没有覆盖情况的老摘要序列化后不该多出 coverage 字段:
// 落档的历史文件、CI 里消费 JSON 的脚本都不该因为这次新增而变样。
func TestSummaryWithoutCoverageOmitsField(t *testing.T) {
	b, err := json.Marshal(Summary{Requests: 3})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "coverage") {
		t.Errorf("没有覆盖情况时不该出现 coverage 字段: %s", b)
	}
}

// 有留档但一道都没卡住 (各字段全零) 也要写出来, 而且是个空对象:
// 界面靠"有没有这个字段"分辨"确实没被截断"和"加这个功能之前的老记录"。
func TestEmptyCoverageIsStillWritten(t *testing.T) {
	rep := Build(nil, time.Now(), nil, Summary{Coverage: &Coverage{}})
	b, err := json.Marshal(rep.Summary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"coverage":{}`) {
		t.Errorf("全零的覆盖情况应当写成空对象: %s", b)
	}
	if rep.Summary.Coverage.Any() {
		t.Error("全零的覆盖情况不该报告有上限卡住")
	}
}

func TestCoverageAnyCoversEveryField(t *testing.T) {
	cases := map[string]Coverage{
		"pages":   {PagesCapped: 1},
		"depth":   {DepthCapped: 1},
		"host":    {HostPagesCapped: 1},
		"hosts":   {HostsDropped: 1},
		"passive": {PassiveDropped: 1},
		"script":  {ScriptsOverQuota: 1},
		"unread":  {ScriptsUnread: 1},
		"budget":  {BudgetExhausted: true},
	}
	for name, c := range cases {
		c := c
		if !c.Any() {
			t.Errorf("%s 卡住了, Any() 却说没有", name)
		}
	}
	var nilCov *Coverage
	if nilCov.Any() {
		t.Error("nil 不该报告有上限卡住")
	}
}

// 字段名是界面 (app.js) 和历史文件共同依赖的契约, 改了名两边都会静默失效。
func TestCoverageJSONFieldNames(t *testing.T) {
	c := Coverage{
		PagesCapped: 1, DepthCapped: 2, HostPagesCapped: 3,
		HostCaps:     []HostCap{{Host: "a.example.com", Dropped: 3}},
		HostsDropped: 4, PassiveDropped: 5, ScriptsOverQuota: 6, ScriptsUnread: 7,
		BudgetExhausted: true,
	}
	b, _ := json.Marshal(c)
	for _, want := range []string{
		`"pages_capped":1`, `"depth_capped":2`, `"host_pages_capped":3`,
		`"host_caps":[{"host":"a.example.com","dropped":3}]`, `"hosts_dropped":4`,
		`"passive_dropped":5`, `"scripts_over_quota":6`, `"scripts_unread":7`,
		`"budget_exhausted":true`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("缺 %s: %s", want, b)
		}
	}
}

// 新增的几道截断也要让 Any() 为真; 而有意折叠的计数不算截断, 单独存在时 Any() 为假。
func TestCoverageAnyForLateSeedsWellKnownAndFolds(t *testing.T) {
	for name, c := range map[string]Coverage{
		"late":      {LateSeedsCapped: 1},
		"wellknown": {WellKnownDropped: 1},
		"sitemaps":  {SitemapsUnread: 1},
	} {
		c := c
		if !c.Any() {
			t.Errorf("%s 是截断, Any 该为真", name)
		}
	}
	for name, c := range map[string]Coverage{
		"facet": {FacetSkipped: 3},
		"route": {RouteCollapsed: 3},
	} {
		c := c
		if c.Any() {
			t.Errorf("%s 是有意折叠, 不该算截断", name)
		}
	}
}
