package r1scan

import (
	"testing"

	"github.com/r1s1226/rscan/internal/engine"
)

// 界面上"主引擎"那一格必须在干活时也说得出自己在干什么。
//
// 起因: 实测跑 example.com 时, 引擎内部的 DOM 检测一轮有 3685 个页面,
// 界面上"主引擎"那一格连着几十分钟一动不动, 看着和卡死没区别。
// 修法是把引擎的日志翻译成子阶段提示 —— 这个测试钉住翻译规则。
func TestEngineSubStageClassify(t *testing.T) {
	cases := []struct {
		log  string
		want string
	}{
		{"正在启动无头浏览器...", "启动无头浏览器"},
		{"正在抓取站点, 同时侦察已发现的注入点 (只发无害探针)...", "抓取站点"},
		{"正在检测 DOM 型 XSS, 共 3685 个页面...", "DOM 检测 3685 个页面"},
		{"正在检测 DOM 型 XSS, 共 12 个页面...", "DOM 检测 12 个页面"},
		{"正在检测存储型 XSS...", "检测存储型"},
		{"正在检测多参数组合注入, 共 42 个端点...", "检测多参数组合"},
		{"正在侦察注入点, 共 154 个参数 (只发无害探针)...", "检测注入点"},
		{"正在侦察参数试探新发现的 16 个注入点...", "检测注入点"},
		{"正在验证反射型 XSS (会发送攻击载荷)...", "检测注入点"},
		{"正在查询被动情报源...", "查询历史归档"},
		{"登录凭据已生效, 本次覆盖登录后的区域。", "校验登录凭据"},
		// 认不出来的日志不该产生任何提示 —— 认错比不认更糟。
		{"识别到的技术: nginx, Spring", ""},
		{"发现 76 个页面, 20 个端点, 154 个注入点", ""},
		{"", ""},
	}
	for _, c := range cases {
		var got string
		w := &engineSink{next: nopSink{}, add: &Additions{
			OnSubStage: func(stage, text, note string) { got = text },
		}}
		w.classify(c.log)
		if got != c.want {
			t.Errorf("日志 %q 翻译成了 %q, 期望 %q", c.log, got, c.want)
		}
	}
}

// 同一个提示不该反复上报: DOM 检测那一行只在开头出现一次, 但抓取进度
// 是每页一条, 不去重的话事件流会被"抓取页面 12/13"这种刷满。
func TestEngineSubStageDedupes(t *testing.T) {
	var count int
	w := &engineSink{next: nopSink{}, add: &Additions{
		OnSubStage: func(stage, text, note string) { count++ },
	}}
	w.emit("抓取页面 12 / 13", "")
	w.emit("抓取页面 12 / 13", "")
	if count != 1 {
		t.Errorf("同样的提示重复上报了 %d 次", count)
	}
	w.emit("抓取页面 13 / 13", "")
	if count != 2 {
		t.Errorf("提示变了应当再报一次, 目前共 %d 次", count)
	}
}

// 没有子阶段回调时 (命令行模式) 不该包装 Sink, 引擎拿到的还是原来那个。
func TestEngineStageProbeNoopWithoutHook(t *testing.T) {
	base := nopSink{}
	if got := engineStageProbe(base, &Additions{}); got != base {
		t.Error("没有子阶段回调时不该包装 Sink")
	}
	if got := engineStageProbe(base, nil); got != base {
		t.Error("add 为 nil 时不该包装 Sink")
	}
	wrapped := engineStageProbe(base, &Additions{OnSubStage: func(string, string, string) {}})
	if wrapped == engine.Sink(base) {
		t.Error("有子阶段回调时应当包装")
	}
}
