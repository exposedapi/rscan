package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// 深挖配额撞顶、被主机数上限丢掉的主机名单, 都要能从留档里读出来。

func TestCoverageAnyCountsDeepOverQuota(t *testing.T) {
	c := Coverage{DeepOverQuota: 1}
	if !c.Any() {
		t.Error("深挖配额撞顶了, Any() 却说没有")
	}
	// 只有名单没有计数不算撞顶: 名单是计数的明细, 不单独成立
	if (&Coverage{HostsDroppedNames: []string{"a.example.com"}}).Any() {
		t.Error("名单是 HostsDropped 的明细, 单独有名单不该算撞顶")
	}
}

// 字段名是界面和历史文件依赖的契约。
func TestCoverageDeepJSONFieldNames(t *testing.T) {
	c := Coverage{
		HostsDropped: 2, HostsDroppedNames: []string{"a.example.com", "b.example.com"},
		DeepOverQuota: 9,
	}
	b, _ := json.Marshal(c)
	for _, want := range []string{
		`"hosts_dropped":2`,
		`"hosts_dropped_names":["a.example.com","b.example.com"]`,
		`"deep_over_quota":9`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("缺 %s: %s", want, b)
		}
	}
}

// 没撞顶时这两个字段不出现: 落档的历史文件、CI 里消费 JSON 的脚本不该因为新增而变样。
func TestCoverageDeepFieldsOmittedWhenZero(t *testing.T) {
	b, _ := json.Marshal(Coverage{PagesCapped: 1})
	for _, bad := range []string{"deep_over_quota", "hosts_dropped_names"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("为零时不该出现 %s: %s", bad, b)
		}
	}
}
