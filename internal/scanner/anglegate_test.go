package scanner

import "testing"

// 尖括号存活判据。
//
// 这条守的是一次实测误报: rossmann.de 把搜索词渲染进页面 (数据流确实成立,
// location.search 流进了 innerHTML), 但渲染前把标签整段剥掉了 ——
// 送 rsA<rsB>rsC 进去, 八处落点出来全是 rsArsC。尖括号根本出不来, 打不通。
//
// 判据必须是"紧跟在污点后面", 不能是"取值里含有尖括号": 接收 innerHTML 的
// 那段 HTML 本身就满是尖括号, 后者会永远为真, 等于没判。
func TestAngleSurvived(t *testing.T) {
	cases := []struct {
		name  string
		value string
		taint string
		want  bool
	}{
		{
			name:  "原样活下来",
			value: `<div>搜索结果: xq7taint<x></div>`,
			taint: "xq7taint",
			want:  true,
		},
		{
			name:  "标签被整段剥掉",
			value: `<span class="font-bold">"xq7taint"</span>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "被转成实体",
			value: `<div>xq7taint&lt;x&gt;</div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "被百分号编码",
			value: `<div>xq7taint%3Cx%3E</div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "周围有尖括号但探针位置没有, 不能算活",
			value: `<div><b>xq7taint</b></div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "取值里没有污点时不下判断",
			value: `<div>别的内容</div>`,
			taint: "xq7taint",
			want:  true,
		},
		{
			name:  "没有污点可比对时不下判断",
			value: `<div>x</div>`,
			taint: "",
			want:  true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := angleSurvived(c.value, c.taint); got != c.want {
				t.Errorf("得到 %v, 期望 %v", got, c.want)
			}
		})
	}
}

// 尖括号闸门只能卡靠标签注入的接收点。
//
// eval、setTimeout 这类收的是 JS 代码, 靠闭合引号; location.href 这类收的是地址,
// 靠伪协议。拿尖括号去卡它们会把真漏洞误杀 —— 靶场里 /dom/eval、/dom/anchor
// 这些用例正是这一类。
func TestNeedsAngleOnlyCoversHTMLSinks(t *testing.T) {
	for _, s := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
		"DOMParser.parseFromString", "Range.createContextualFragment",
		"iframe.srcdoc", "jQuery.html",
	} {
		if !needsAngle(s) {
			t.Errorf("%s 是靠标签注入的接收点, 应当受尖括号判据约束", s)
		}
	}
	for _, s := range []string{
		"eval", "Function", "setTimeout", "setInterval", "jQuery.globalEval",
		"setAttribute:onerror", "a.href", "location.href", "window.open",
		"script.src", "iframe.src", "form.action",
	} {
		if needsAngle(s) {
			t.Errorf("%s 不靠尖括号利用, 不该受这条判据约束 —— 会误杀真漏洞", s)
		}
	}
}

// 探针值必须以污点开头。归因是按污点做子串匹配的, 不满足这一点就会错位。
func TestProbeValueKeepsTaintAsPrefix(t *testing.T) {
	sl := slot{kind: slotQuery, param: "q", taint: "xq7abc"}
	v := sl.probeValue()
	if len(v) <= len(sl.taint) || v[:len(sl.taint)] != sl.taint {
		t.Fatalf("探针值 %q 必须以污点 %q 开头", v, sl.taint)
	}
	if !angleSurvived(v, sl.taint) {
		t.Error("原样送达时应当判定为存活")
	}
}
