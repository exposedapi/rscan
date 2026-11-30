package scanner

import "testing"

// 污点落在地址的查询串里时要求实际确认, 不能凭"流进了 sink"就报。
//
// 这条守的是一整类误报: 站点把当前页面地址拼进统计上报、日志、跳转参数,
// 于是任意查询参数都会"流入某个 sink" —— 换个参数名就多一条发现,
// 而问题根本不在参数上。
//
// 判据原来只认带 :// 的写法。实测 dongchedi.com 漏了两种形态:
// 省掉协议的 hm.baidu.com/hm.gif?... , 以及把页面地址百分号编码之后
// 塞进另一个地址的参数里 (u=https%3A%2F%2F...) —— 整串里没有 ://。
// 一个页面因此报出五条中危, 参数名各不相同。
func TestTaintInsideURLQueryCoversSchemelessAndEncoded(t *testing.T) {
	const T = "rsTAINT"
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{
			"带协议的查询串",
			`fetch("https://log.example.com/collect?u=page&ref=` + T + `")`,
			true,
		},
		{
			"省掉协议的查询串",
			`return (["hm.baidu.com/hm.gif?cc=1&v=1.3.2&u=` + T + `"])`,
			true,
		},
		{
			"页面地址被百分号编码后塞进参数",
			`return (["hm.baidu.com/hm.gif?ww=758&u=https%3A%2F%2Fwww.a.com%2F%3Fq%3D` + T + `"])`,
			true,
		},
		{
			"污点在问号前面, 不算落在查询串里",
			`fetch("https://log.example.com/` + T + `/collect?u=page")`,
			false,
		},
		{
			"只是一句带问号的文本, 不是地址",
			`el.innerHTML = "你确定吗? 输入的是 ` + T + `"`,
			false,
		},
		{
			"问号后面没有等号, 不像查询串",
			`el.innerHTML = "a.b? ` + T + `"`,
			false,
		},
		{
			"污点被引号隔开, 不算同一个串",
			`el.innerHTML = "https://a.com/x?u=1" + "` + T + `"`,
			false,
		},
		{
			"污点根本不在里面",
			`fetch("https://log.example.com/collect?u=page")`,
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := taintInsideURLQuery(c.value, T); got != c.want {
				t.Errorf("判成 %v, 期望 %v", got, c.want)
			}
		})
	}
}

// 真正能逃逸的位置不该被这条判据吃掉。
//
// 判据只是"要求实际确认", 不是"直接丢弃"。但对查询串探测来说,
// 侦察模式下确认不了就等于不报, 所以判宽一点点都会连累真发现。
// 污点一旦越过引号边界, 就不再是同一个串, 必须放行。
func TestGenuineEscapeIsNotSwallowed(t *testing.T) {
	const T = "rsTAINT"
	// 污点闭合了引号又另起一段, 这是真能打通的形状
	if taintInsideURLQuery(`el.innerHTML = "<a href='/s?q=1'>x</a>"; alert("`+T+`")`, T) {
		t.Error("污点已经越过引号边界, 不该算落在查询串里")
	}
	// 污点落在一段纯代码里, 和地址无关
	if taintInsideURLQuery(`eval("var x="+`+T+`)`, T) {
		t.Error("裸代码位置不该算落在查询串里")
	}
}
