package scanner

import "testing"

// 污点落在地址的查询值里时不能直接报, 必须确认执行。
//
// 用例全部取自 某保险站 的实测数据。那次扫描报了五条 DOM 型"存疑",
// 证据都指向同一个第三方分析像素 —— 页面把自己的地址和 referrer 塞进统计
// 请求的查询串。浏览器里验过: 送 < 进去, 出来是 %253C, 双重编码,
// 整个文档里一处原始尖括号都没有, 根本打不通。
func TestTaintInsideURLQuery(t *testing.T) {
	cases := []struct {
		name  string
		value string
		taint string
		want  bool
	}{
		{
			name: "分析像素把页面地址塞进查询串",
			value: `<img src="https://tau.collect.igodigital.com/c2/500009217/track_page_view` +
				`?payload=%7B%22title%22%3A%22Income%22%2C%22url%22%3A%22rscantaint%22%7D" width="1">`,
			taint: "rscantaint",
			want:  true,
		},
		{
			name:  "统计请求的 page_path 参数",
			value: `<img src="https://bat.bing.com/action/0?ti=1&page_path=%2Fa%23rscantaint&spa=Y">`,
			taint: "rscantaint",
			want:  true,
		},
		{
			name:  "真注入: 污点直接落在 HTML 文本里",
			value: `<div>搜索结果: rscantaint</div>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "真注入: 污点落在属性值里但不在地址的查询部分",
			value: `<a href="/profile/rscantaint">go</a>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "真注入: 污点占住整个地址开头, 伪协议打得通",
			value: `<a href="rscantaint">go</a>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "地址的路径部分, 不是查询值",
			value: `<img src="https://cdn.example.com/img/rscantaint.png">`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "污点根本不在取值里",
			value: `<div>nothing here</div>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "看着像查询串但不是地址",
			value: `<div>a?b=rscantaint</div>`,
			taint: "rscantaint",
			want:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := taintInsideURLQuery(c.value, c.taint); got != c.want {
				t.Errorf("得到 %v, 期望 %v", got, c.want)
			}
		})
	}
}
