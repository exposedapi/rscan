package scanner

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

var pseudoNameRe = regexp.MustCompile(`^(append|seg\d+)$`)

// The pseudo names of path points (append / seg0..) must not take up the DOM's 12 slots per page:
// when 12 real names are mined from the page scripts, not one of them may be squeezed out.
func TestDOMPseudoSkipPathNames(t *testing.T) {
	page := "http://127.0.0.1:41000/a/b/c/d"
	base := &model.Request{Method: "GET", URL: page}
	points := model.PathPoints(base)
	if len(points) < 3 {
		t.Fatalf("the fixture should produce several path points, got %d", len(points))
	}
	points = append(points, &model.InjectionPoint{Base: &model.Request{Method: "GET", URL: "http://127.0.0.1:41000/other"}, Location: model.LocQuery, Name: "zq"})
	var mined []string
	for i := 1; i <= 12; i++ {
		mined = append(mined, fmt.Sprintf("m%d", i))
	}
	got := BuildDOMTargets(nil, points, map[string][]string{page: mined}, nil)
	if len(got) != 2 || got[0].URL != page {
		t.Fatalf("the DOM targets should stay unchanged: %+v", got)
	}
	for _, n := range got[0].Params {
		if pseudoNameRe.MatchString(n) {
			t.Fatalf("the pseudo name %q should not enter the parameter list: %v", n, got[0].Params)
		}
	}
	kept := dedupeNames(page, got[0].Params, maxDOMParamsPerPage)
	have := map[string]bool{}
	for _, n := range kept {
		have[n] = true
	}
	for _, m := range mined {
		if !have[m] {
			t.Errorf("the mined name %s was squeezed out of the first %d: %v", m, maxDOMParamsPerPage, kept)
		}
	}
}

// Control: the names of real query/form/JSON points enter as before; a URL with only path points is
// a DOM target as before.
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
		t.Fatalf("a page with only path points must still be a DOM target: %+v", got)
	}
	have := map[string]bool{}
	for _, n := range by[q].Params {
		have[n] = true
	}
	for _, n := range []string{"kw", "fname", "jname"} {
		if !have[n] {
			t.Errorf("the real parameter name %s is missing: %v", n, by[q].Params)
		}
	}
}
