package model

import "testing"

// 生成注入点和拼请求 URL 必须用同一套切分, 否则"第 N 段"指的不是同一截路径。
func TestSplitPathSegments(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"/a/b/c", []string{"a", "b", "c"}},
		{"/a/b/", []string{"a", "b"}}, // 末尾空段要去掉
		{"/", nil},
		{"", nil},
		{"/only", []string{"only"}},
	}
	for _, c := range cases {
		got := SplitPathSegments(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("%q 切出 %v, 期望 %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%q 切出 %v, 期望 %v", c.in, got, c.want)
			}
		}
	}
}

func TestPathPointsSkipsStaticAssets(t *testing.T) {
	for _, u := range []string{
		"https://x.com/app/bundle.js",
		"https://x.com/a/style.css",
		"https://x.com/i/logo.png",
	} {
		if got := PathPoints(&Request{Method: "GET", URL: u}); got != nil {
			t.Errorf("%s 是静态资源, 不该生成路径注入点, 却生成了 %d 个", u, len(got))
		}
	}
}

// 路径段和查询参数一样可控, 没有任何查询参数的 URL 也必须能产出注入点 ——
// 纯静态站点在面包屑和 404 页上回显路径是很常见的。
func TestPathPointsCoverSegmentsAndAppend(t *testing.T) {
	pts := PathPoints(&Request{Method: "GET", URL: "https://x.com/shop/item/1001"})
	names := map[string]string{}
	for _, p := range pts {
		if p.Location != LocPath {
			t.Fatalf("位置应当是 path, 得到 %s", p.Location)
		}
		names[p.Name] = p.Original
	}
	for _, want := range []string{PathAppendName, "seg0", "seg1", "seg2"} {
		if _, ok := names[want]; !ok {
			t.Errorf("缺少注入点 %s, 实际有 %v", want, names)
		}
	}
	if names["seg2"] != "1001" {
		t.Errorf("seg2 的原值是 %q, 期望 1001", names["seg2"])
	}
}

func TestPathPointsCapsDeepPaths(t *testing.T) {
	pts := PathPoints(&Request{Method: "GET", URL: "https://x.com/a/b/c/d/e/f/g/h"})
	// 追加点 1 个 + 最多 maxPathSegments 个段
	if len(pts) > maxPathSegments+1 {
		t.Fatalf("深路径产出 %d 个注入点, 超过上限 %d", len(pts), maxPathSegments+1)
	}
	// 越靠后的段越可能可控, 所以保留的应当是末尾那几段
	last := pts[len(pts)-1]
	if last.Original != "h" {
		t.Errorf("末段原值是 %q, 期望保留最后一段 h", last.Original)
	}
}
