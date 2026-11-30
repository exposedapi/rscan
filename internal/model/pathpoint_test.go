package model

import "testing"

// generating injection points and building the request URL must use the same splitting, otherwise "segment N" does not refer to the same stretch of the path.
func TestSplitPathSegments(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"/a/b/c", []string{"a", "b", "c"}},
		{"/a/b/", []string{"a", "b"}}, // the trailing empty segment has to go
		{"/", nil},
		{"", nil},
		{"/only", []string{"only"}},
	}
	for _, c := range cases {
		got := SplitPathSegments(c.in)
		if len(got) != len(c.want) {
			t.Fatalf("%q cut into %v, want %v", c.in, got, c.want)
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Fatalf("%q cut into %v, want %v", c.in, got, c.want)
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
			t.Errorf("%s is a static asset, no path injection point should be generated, yet %d were", u, len(got))
		}
	}
}

// a path segment is just as controllable as a query parameter, so a URL without a single query parameter must still yield injection points --
// it is very common for a purely static site to reflect the path on breadcrumbs and 404 pages.
func TestPathPointsCoverSegmentsAndAppend(t *testing.T) {
	pts := PathPoints(&Request{Method: "GET", URL: "https://x.com/shop/item/1001"})
	names := map[string]string{}
	for _, p := range pts {
		if p.Location != LocPath {
			t.Fatalf("location should be path, got %s", p.Location)
		}
		names[p.Name] = p.Original
	}
	for _, want := range []string{PathAppendName, "seg0", "seg1", "seg2"} {
		if _, ok := names[want]; !ok {
			t.Errorf("missing injection point %s, got %v", want, names)
		}
	}
	if names["seg2"] != "1001" {
		t.Errorf("the original value of seg2 is %q, want 1001", names["seg2"])
	}
}

func TestPathPointsCapsDeepPaths(t *testing.T) {
	pts := PathPoints(&Request{Method: "GET", URL: "https://x.com/a/b/c/d/e/f/g/h"})
	// 1 append point + at most maxPathSegments segments
	if len(pts) > maxPathSegments+1 {
		t.Fatalf("a deep path yielded %d injection points, over the cap %d", len(pts), maxPathSegments+1)
	}
	// the later a segment sits the more likely it is controllable, so the ones kept should be the last few
	last := pts[len(pts)-1]
	if last.Original != "h" {
		t.Errorf("the last segment's original value is %q, want the last segment h to be kept", last.Original)
	}
}
