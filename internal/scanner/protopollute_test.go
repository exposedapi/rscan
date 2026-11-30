package scanner

import (
	"strings"
	"testing"
)

// 污染向量绝不能发进查询串。
//
// 这是整条功能上唯一一处能造成真实伤害的地方, 所以单独拎出来测。
// __proto__[x]=1 发进查询串时, Node 那边凡是把查询参数合并进对象的写法
// 都可能被污染, 而服务端的 Object.prototype 是全站共用的 ——
// 那会影响这个站点的其他用户, 属于破坏性操作。
// 片段则完全在浏览器里, 不随请求发出去。
func TestPollutionVectorsStayInFragment(t *testing.T) {
	for _, v := range ppVectors() {
		if !ppVectorLooksSafe(v) {
			t.Errorf("向量 %q 会被当成查询串发给服务端", v)
		}
		// 向量本身不该带上主机或协议 —— 那说明拼错了位置
		if strings.Contains(v, "://") || strings.HasPrefix(v, "/") {
			t.Errorf("向量 %q 看起来不是片段内容", v)
		}
	}
	if len(ppVectors()) == 0 {
		t.Fatal("一条向量都没有, 等于这个功能没开")
	}
}

// 几种绕过写法都要覆盖到。
//
// 只挡 __proto__ 这个名字是最常见的半吊子修法, constructor.prototype
// 那条路照样通。两条都试才谈得上把话说准。
func TestPollutionVectorsCoverBypassForms(t *testing.T) {
	all := strings.Join(ppVectors(), " ")
	for _, want := range []string{"__proto__[", "__proto__.", "constructor[prototype]", "constructor.prototype"} {
		if !strings.Contains(all, want) {
			t.Errorf("缺少写法 %q", want)
		}
	}
	// 每条都要带上标记, 否则检测那头读不到
	for _, v := range ppVectors() {
		if !strings.Contains(v, ppMarker) {
			t.Errorf("向量 %q 没带标记 %s, 浏览器那头读不出结果", v, ppMarker)
		}
	}
}

// 标记名必须够怪, 不能和页面自己的属性撞上。
//
// 撞上的后果是把页面本来就有的属性当成污染成功, 报一条假的。
func TestPollutionMarkerIsDistinctive(t *testing.T) {
	if len(ppMarker) < 8 {
		t.Errorf("标记 %q 太短, 容易和页面属性撞上", ppMarker)
	}
	for _, common := range []string{"id", "name", "type", "value", "data", "key", "length", "toString"} {
		if strings.EqualFold(ppMarker, common) {
			t.Errorf("标记不能用 %q 这种常见属性名", common)
		}
	}
}

// 安全判据本身要能分辨对错 —— 否则它等于没写。
func TestVectorSafetyCheckActuallyDiscriminates(t *testing.T) {
	safe := []string{"?__proto__[x]=1", "__proto__[x]=1", "?a.b=1"}
	unsafe := []string{"a=1&__proto__[x]=1", "x?y&__proto__[z]=1"}
	for _, v := range safe {
		if !ppVectorLooksSafe(v) {
			t.Errorf("%q 应当判成安全", v)
		}
	}
	for _, v := range unsafe {
		if ppVectorLooksSafe(v) {
			t.Errorf("%q 不该判成安全", v)
		}
	}
}
