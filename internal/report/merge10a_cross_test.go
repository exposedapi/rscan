package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// 合并后的交叉测试 (V10a): 按主机的查询串探测开关 (RL2F) 和可调上限的建议 (RL3F) 都往 Coverage 里加了字段,
// 并且都碰了 Coverage 结构体的尾部与 Any()。这里证明它们合在一起之后: 每个补丁的触发条件单独成立、一起也成立;
// JSON 键不撞; 往返无损; 默认 (全零) 时一个键也不多。

// mergedHostile 是会出现在名单里的恶意主机名。
const mergedHostile = "<img src=x onerror=alert(1)>.example.com"

// fullMergedCoverage 把两个补丁的字段全部填上。
func fullMergedCoverage() Coverage {
	return Coverage{
		// 既有的截断 (base)
		PagesCapped: 5, DeepOverQuota: 40, WellKnownDropped: 200,
		HostsDropped: 2, HostsDroppedNames: []string{mergedHostile, "b.example.com"},
		HostCaps: []HostCap{{Host: mergedHostile, Dropped: 9}},
		// RL2F
		QueryProbeOffHosts: []string{mergedHostile, "noisy.example.com", "*"}, QueryProbeOffCount: 3,
		// RL3F
		CapAdvice: &CapAdvice{
			Deep:        &DeepAdvice{Limit: 60, HostShare: 30, OverGlobal: 5, OverHost: 11, NeedGlobal: 71, NeedHost: 41, MaxEffectiveGlobal: 6000},
			Sitemap:     &SitemapAdvice{Cap: 500, Need: 700, MaxEffective: 2500, BoundBy: "max_pages"},
			HostEntries: &HostEntriesAdvice{PerHost: 15, Total: 300, PerHostDropped: 7, TotalDropped: 150, NeedPerHost: 40, NeedTotal: 450, MaxEffectivePerHost: 50, MaxEffectiveTotal: 1200},
		},
	}
}

// 每个补丁的触发条件单独成立; 一起成立; RL3F 的分账按它自己的约定不进 Any() (它依附的计数在, Any() 才为真)。
func TestMergedCoverageAnyEachAloneAndTogether(t *testing.T) {
	adv := &CapAdvice{Deep: &DeepAdvice{Limit: 60, HostShare: 30, OverGlobal: 5, NeedGlobal: 71}}
	cases := []struct {
		name string
		c    *Coverage
		want bool
	}{
		{"nil", nil, false},
		{"空", &Coverage{}, false},
		{"RL2 总数", &Coverage{QueryProbeOffCount: 1}, true},
		{"RL2 只有名单", &Coverage{QueryProbeOffHosts: []string{"a.example.com"}}, true},
		{"RL3 只有分账 (按约定不触发)", &Coverage{CapAdvice: adv}, false},
		{"RL3 分账 + 深挖配额被挡", &Coverage{CapAdvice: adv, DeepOverQuota: 3}, true},
		{"RL3 分账 + robots/sitemap 被挡", &Coverage{CapAdvice: &CapAdvice{Sitemap: &SitemapAdvice{Cap: 500, Need: 700}}, WellKnownDropped: 200}, true},
		{"RL2+RL3 分账不带计数", &Coverage{QueryProbeOffCount: 2, CapAdvice: adv}, true},
		{"RL2+RL3 都有", &Coverage{QueryProbeOffCount: 2, CapAdvice: adv, DeepOverQuota: 3}, true},
		{"全有", func() *Coverage { c := fullMergedCoverage(); return &c }(), true},
	}
	for _, tc := range cases {
		if got := tc.c.Any(); got != tc.want {
			t.Errorf("%s: Any() = %v, 期望 %v", tc.name, got, tc.want)
		}
	}
	// 只靠对方的触发项也为真 (合并没有让某一项把另一项盖掉)。
	onlyQP := Coverage{QueryProbeOffCount: 2, QueryProbeOffHosts: []string{"a"}, CapAdvice: adv}
	onlyCap := Coverage{DeepOverQuota: 3, CapAdvice: adv}
	if !onlyQP.Any() || !onlyCap.Any() {
		t.Errorf("每个补丁的触发项各自都该让 Any() 为真: qp=%v cap=%v", onlyQP.Any(), onlyCap.Any())
	}
}

// JSON: 两个补丁的键全部出现, 互不相撞 (顶层键唯一、struct tag 唯一), 往返无损。
func TestMergedCoverageJSONKeysDoNotCollide(t *testing.T) {
	in := fullMergedCoverage()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, _ := dec.Token(); tok != json.Delim('{') {
		t.Fatalf("不是对象: %s", b)
	}
	seen := map[string]int{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		seen[k.(string)]++
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("顶层键 %q 出现了 %d 次", k, n)
		}
	}
	for _, want := range []string{
		"query_probe_off_hosts", "query_probe_off_count", // RL2F
		"cap_advice", // RL3F
		"pages_capped", "deep_over_quota", "well_known_dropped", "hosts_dropped_names", "host_caps",
	} {
		if seen[want] != 1 {
			t.Errorf("JSON 缺顶层键 %q: %s", want, b)
		}
	}
	for _, want := range []string{`"cap_advice":{"deep":{`, `"sitemap":{"cap":500,"need":700`, `"host_entries":{"per_host":15,"total":300`,
		`"query_probe_off_hosts":["`, `"query_probe_off_count":3`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("JSON 缺 %s", want)
		}
	}
	tags := map[string]string{}
	typ := reflect.TypeOf(Coverage{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		name := strings.Split(f.Tag.Get("json"), ",")[0]
		if name == "" || name == "-" {
			t.Errorf("字段 %s 没有 json 键", f.Name)
			continue
		}
		if prev, dup := tags[name]; dup {
			t.Errorf("json 键 %q 被 %s 和 %s 同时使用", name, prev, f.Name)
		}
		tags[name] = f.Name
	}
	var out Coverage
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("往返不一致:\n%+v\n%+v", in, out)
	}
	rb, _ := json.Marshal(Summary{Pages: 3, Coverage: &in})
	if !strings.Contains(string(rb), `"coverage":{`) || !strings.Contains(string(rb), `"cap_advice"`) || !strings.Contains(string(rb), `"query_probe_off_count":3`) {
		t.Errorf("Summary JSON 里缺 coverage 的内容: %s", rb)
	}
}

// 默认: 两个补丁都没有触发时, 命令行 JSON 一个新键也不多 (与合并之前一字不差)。
func TestMergedCoverageDefaultsAddNoKeys(t *testing.T) {
	for _, c := range []Coverage{{}, {PagesCapped: 3}, {DeepOverQuota: 4, WellKnownDropped: 9}} {
		b, _ := json.Marshal(c)
		for _, k := range []string{"query_probe", "cap_advice"} {
			if strings.Contains(string(b), k) {
				t.Errorf("零值不该出现 %q: %s", k, b)
			}
		}
	}
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil, Summary{Requests: 3, Pages: 2, InjectionPoints: 4})
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "coverage") {
		t.Errorf("没有截断时 JSON 里不该有 coverage: %s", b)
	}
}

// 文本 / HTML / JSON 文件: 两个补丁的字段一起存在时, 文件能写出来、恶意主机名不会变成可执行标签、JSON 往返无损。
func TestMergedCoverageReportsTextHTMLJSONTogether(t *testing.T) {
	c := fullMergedCoverage()
	r := Build([]string{"https://t.example.com/"}, time.Now(), nil,
		Summary{Requests: 5575, Pages: 1041, Endpoints: 80, InjectionPoints: 4233, Coverage: &c})
	var buf bytes.Buffer
	r.WriteText(&buf)
	if strings.Contains(buf.String(), "<img src=x") {
		t.Errorf("文本报告里出现了未转义的恶意主机名:\n%s", buf.String())
	}
	dir := t.TempDir()
	htmlPath, jsonPath := filepath.Join(dir, "r.html"), filepath.Join(dir, "r.json")
	if err := r.WriteHTML(htmlPath); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteJSON(jsonPath); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(htmlPath)
	if strings.Contains(string(html), "<img src=x") {
		t.Error("HTML 报告里的主机名没有转义")
	}
	js, _ := os.ReadFile(jsonPath)
	var back struct {
		Summary struct {
			Coverage Coverage `json:"coverage"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(js, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Summary.Coverage, c) {
		t.Errorf("JSON 文件里的 coverage 与写入的不同:\n%+v\n%+v", back.Summary.Coverage, c)
	}
}
