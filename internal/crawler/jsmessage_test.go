package crawler

import (
	"strings"
	"testing"
)

// 不检查来源、又能落到危险接收点的处理器, 必须被挑出来。
//
// 这是靶场 /dom/message 的形状: 收到什么就往 innerHTML 塞。
func TestRiskyHandlerIsFound(t *testing.T) {
	js := `window.addEventListener('message', function(e){` +
		`var d = (e.data && e.data.message) ? e.data.message : e.data;` +
		`document.getElementById('out').innerHTML = d;});`

	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	h := hs[0]
	if h.ChecksOrigin {
		t.Error("这个处理器没有检查来源, 不该判成检查了")
	}
	if !h.Risky() {
		t.Error("不检查来源又有危险接收点, 应当算作线索")
	}
	if len(h.Sinks) == 0 || !strings.Contains(strings.Join(h.Sinks, ","), "innerHTML") {
		t.Errorf("应当识别出 innerHTML 接收点, 实际 %v", h.Sinks)
	}
	if strings.Join(h.Fields, ",") != "data,message" && len(h.Fields) == 0 {
		t.Errorf("应当读出 e.data 的字段名, 实际 %v", h.Fields)
	}
}

// 检查了来源的不该被当成线索 —— 外站根本发不进去。
//
// 这是 bns.example.com 的 milo.js 的形状: sink 是实打实的 eval,
// 但前面有一道 *.example.com 白名单, 实测跨源发过去直接被挡。
// 把它当线索报出来就是在制造噪声。
func TestOriginCheckedHandlerIsNotFlagged(t *testing.T) {
	js := `window.addEventListener("message", function (e) {` +
		`if (!self.isLegalOrigin(e.origin)) { return; }` +
		`var eData = {};` +
		`if ("string" == typeof e.data) { try { eval("eData=" + e.data); } catch (err) {} }` +
		`if (eData && eData.callbackName && "done" == eData.action) {} });`

	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	h := hs[0]
	if !h.ChecksOrigin {
		t.Error("处理器引用了 e.origin, 应当判成检查了来源")
	}
	if h.Risky() {
		t.Error("检查了来源的处理器不该被当成线索")
	}
	// sink 还是要如实记下来, 只是不单独提出来
	if len(h.Sinks) == 0 {
		t.Error("体内有 eval, 应当记下这个接收点")
	}
}

// 各种装监听器的写法都要认得。
func TestHandlerEntryForms(t *testing.T) {
	bodies := map[string]string{
		"addEventListener 双引号": `window.addEventListener("message", function(e){eval(e.data)});`,
		"addEventListener 单引号": `addEventListener('message',function(e){eval(e.data)});`,
		"addEventListener 带空格": `window.addEventListener ( "message" , h);eval(x.data);`,
		"onmessage 赋值":         `window.onmessage = function(e){ eval(e.data) };`,
		"大小写混写":                `window.addEventListener("MESSAGE", function(e){eval(e.data)});`,
	}
	for name, js := range bodies {
		t.Run(name, func(t *testing.T) {
			if len(MineMessageHandlers(js)) == 0 {
				t.Errorf("没认出这种写法: %s", js)
			}
		})
	}
}

// 没有危险接收点的处理器不算线索 —— 打通了也没用。
func TestHandlerWithoutSinkIsNotRisky(t *testing.T) {
	js := `window.addEventListener('message', function(e){ console.log(e.data); count++; });`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	if hs[0].Risky() {
		t.Error("只打日志的处理器不该被当成线索")
	}
}

// 没有 message 处理器的脚本不该凭空产出结果。
func TestNoHandlersInOrdinaryScript(t *testing.T) {
	js := `function f(a,b){return a+b} var x = document.querySelector('.msg'); x.innerHTML = 'hi';`
	if hs := MineMessageHandlers(js); len(hs) != 0 {
		t.Errorf("普通脚本里不该挖出处理器, 实际 %d 个", len(hs))
	}
}

// 要读出处理器依赖的消息字段。
//
// 这是后续能构造出"被接得住的消息"的前提: 真实处理器常常要求
// data.action 等于某个值, 通用探针发个字符串过去根本进不了那条分支。
func TestHandlerFieldsAreExtracted(t *testing.T) {
	js := `window.addEventListener('message', function(e){` +
		`if (e.data.action !== 'save') return;` +
		`var t = e.data["title"]; document.write(t);});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	got := strings.Join(hs[0].Fields, ",")
	for _, want := range []string{"action", "title"} {
		if !strings.Contains(got, want) {
			t.Errorf("应当读出字段 %q, 实际 %v", want, hs[0].Fields)
		}
	}
}

// 一段脚本里有多个处理器时要分别看待。
func TestMultipleHandlersJudgedSeparately(t *testing.T) {
	js := `window.addEventListener('message', function(e){if(e.origin!==o)return;eval(e.data)});` +
		strings.Repeat(" ", 2100) +
		`window.addEventListener('message', function(e){document.write(e.data)});`
	hs := MineMessageHandlers(js)
	if len(hs) != 2 {
		t.Fatalf("应当挖出 2 个处理器, 实际 %d 个", len(hs))
	}
	if !hs[0].ChecksOrigin {
		t.Error("第一个检查了来源")
	}
	if hs[1].ChecksOrigin {
		t.Error("第二个没有检查来源")
	}
	if hs[0].Risky() || !hs[1].Risky() {
		t.Errorf("只有第二个该算线索, 实际 %v / %v", hs[0].Risky(), hs[1].Risky())
	}
}

// 要读出"字段必须等于什么", 否则构造不出能被接住的消息。
//
// 真实处理器普遍先做一道结构校验再干活。通用探针发个字符串过去,
// 连那条分支都进不了, 数据流永远测不出来 —— 这正是 postMessage
// 这类入口在扫描器上长期是盲区的原因。
func TestHandlerGuardsAreExtracted(t *testing.T) {
	cases := []struct {
		name  string
		js    string
		field string
		want  string
	}{
		{
			"正向比较",
			`window.addEventListener('message',function(e){` +
				`if(e.data.action !== "save") return;` +
				`document.write(e.data.title)});`,
			"action", "save",
		},
		{
			"反向比较 (Yoda 写法)",
			`window.addEventListener('message',function(e){` +
				`if("done" == e.data.action){eval(e.data.payload)}});`,
			"action", "done",
		},
		{
			"单引号字面量",
			`window.addEventListener('message',function(e){` +
				`if(e.data.type === 'render'){document.write(e.data.html)}});`,
			"type", "render",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := MineMessageHandlers(c.js)
			if len(hs) != 1 {
				t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
			}
			if got := hs[0].Guards[c.field]; got != c.want {
				t.Errorf("字段 %s 的门槛值应当是 %q, 实际 %q (全部: %v)",
					c.field, c.want, got, hs[0].Guards)
			}
		})
	}
}

// 处理器体内和消息无关的比较不该被收进来。
//
// 收多了的后果是构造出的消息带一堆无关的键, 反而可能让处理器走进
// 别的分支。只认已经确认是消息字段的那些名字。
func TestUnrelatedComparisonsAreIgnored(t *testing.T) {
	js := `window.addEventListener('message',function(e){` +
		`var mode = getMode(); if(mode === "debug"){log()}` +
		`if(e.data.action === "go"){document.write(e.data.body)}});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	if _, bad := hs[0].Guards["mode"]; bad {
		t.Errorf("mode 是局部变量不是消息字段, 不该收进门槛值: %v", hs[0].Guards)
	}
	if hs[0].Guards["action"] != "go" {
		t.Errorf("action 的门槛值应当是 go, 实际 %v", hs[0].Guards)
	}
}

// 没有门槛的处理器不该凭空造出门槛值。
func TestNoGuardsWhenHandlerAcceptsAnything(t *testing.T) {
	js := `window.addEventListener('message',function(e){document.write(e.data)});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("应当挖出 1 个处理器, 实际 %d 个", len(hs))
	}
	if len(hs[0].Guards) != 0 {
		t.Errorf("这个处理器什么都收, 不该有门槛值: %v", hs[0].Guards)
	}
}
