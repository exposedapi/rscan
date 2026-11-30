package scanner

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

var pseudoNameRe = regexp.MustCompile(`^(append|seg\d+)$`)

// 路径点的伪名字 (append / seg0..) 不能占 DOM 每页 12 个名额:
// 页面脚本里挖出 12 个真名字时, 一个都不许被挤掉。
func TestDOMPseudoSkipPathNames(t *testing.T) {
	page := "http://127.0.0.1:41000/a/b/c/d"
	base := &model.Request{Method: "GET", URL: page}
	points := model.PathPoints(base)
	if len(points) < 3 {
		t.Fatalf("夹具应产生多个路径点, got %d", len(points))
	}
	points = append(points, &model.InjectionPoint{Base: &model.Request{Method: "GET", URL: "http://127.0.0.1:41000/other"}, Location: model.LocQuery, Name: "zq"})
	var mined []string
	for i := 1; i <= 12; i++ {
		mined = append(mined, fmt.Sprintf("m%d", i))
	}
	got := BuildDOMTargets(nil, points, map[string][]string{page: mined}, nil)
	if len(got) != 2 || got[0].URL != page {
		t.Fatalf("DOM 目标应保持不变: %+v", got)
	}
	for _, n := range got[0].Params {
		if pseudoNameRe.MatchString(n) {
			t.Fatalf("伪名字 %q 不应进入参数列表: %v", n, got[0].Params)
		}
	}
	kept := dedupeNames(page, got[0].Params, maxDOMParamsPerPage)
	have := map[string]bool{}
	for _, n := range kept {
		have[n] = true
	}
	for _, m := range mined {
		if !have[m] {
			t.Errorf("挖出的名字 %s 被挤出前 %d 个: %v", m, maxDOMParamsPerPage, kept)
		}
	}
}

// 对照: 真正的查询/表单/JSON 点名字照旧进入; 仅有路径点的 URL 照旧是 DOM 目标。
func TestDOMPseudoKeepRealPoints(t *testing.T) {
	pg := "http://127.0.0.1:41001/x/y"
	q := "http://127.0.0.1:41001/s"
	pts := model.PathPoints(&model.Request{Method: "GET", URL: pg})
	pts = append(pts,
		&model.InjectionPoint{Base: &model.Request{Method: "GET", URL: q}, Location: model.LocQuery, Name: "kw"},
		&model.InjectionPoint{Base: &model.Request{Method: "POST", URL: q}, Location: model.LocForm, Name: "fname"},
		&model.InjectionPoint{Base: &model.Request{Method: "POST", URL: q}, Location: model.LocJSON, Name: "jname"},
	)
	got := BuildDOMTargets(nil, pts, nil, nil)
	by := map[string]DOMTarget{}
	for _, d := range got {
		by[d.URL] = d
	}
	if _, ok := by[pg]; !ok {
		t.Fatalf("仅有路径点的页面仍须是 DOM 目标: %+v", got)
	}
	have := map[string]bool{}
	for _, n := range by[q].Params {
		have[n] = true
	}
	for _, n := range []string{"kw", "fname", "jname"} {
		if !have[n] {
			t.Errorf("真实参数名 %s 丢失: %v", n, by[q].Params)
		}
	}
}
