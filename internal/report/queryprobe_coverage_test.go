package report

import (
	"encoding/json"
	"strings"
	"testing"
)

// 按主机停掉的 DOM 查询串探测是覆盖面的真实缺口, 要进截断判断和留档。

func TestCoverageAnyCountsQueryProbeOff(t *testing.T) {
	if !(&Coverage{QueryProbeOffCount: 1, QueryProbeOffHosts: []string{"a.example.com"}}).Any() {
		t.Error("有主机的查询串探测被停掉了, Any() 却说没有")
	}
	if !(&Coverage{QueryProbeOffCount: 300}).Any() {
		t.Error("只有总数 (名单被截断到 0 个以外的情形) 也该算")
	}
	if (&Coverage{}).Any() {
		t.Error("全零的留档不该算撞顶")
	}
}

// 字段名是界面和历史文件依赖的契约; 没停用任何主机时两个字段都不出现,
// 命令行 JSON 与加这一项之前一字不差。
func TestCoverageQueryProbeOffJSON(t *testing.T) {
	b, _ := json.Marshal(Coverage{QueryProbeOffHosts: []string{"a.example.com", "*"}, QueryProbeOffCount: 2})
	for _, want := range []string{`"query_probe_off_hosts":["a.example.com","*"]`, `"query_probe_off_count":2`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("缺 %s: %s", want, b)
		}
	}
	b, _ = json.Marshal(Coverage{PagesCapped: 3})
	if strings.Contains(string(b), "query_probe") {
		t.Errorf("没停用任何主机时不该出现这两个字段: %s", b)
	}
}
