package scanner

import "testing"

// When the taint lands in a query value of a URL it must not be reported outright; execution has to be confirmed.
//
// The cases are taken entirely from measurements on one insurance site. That scan reported five
// DOM "possible" findings, and the evidence all pointed at the same third-party analytics
// pixel -- the page stuffs its own URL and the referrer into the query string of the telemetry
// request. Verified in the browser: send < in and %253C comes out, double-encoded,
// and there is not one raw angle bracket anywhere in the whole document, so it does not go through at all.
func TestTaintInsideURLQuery(t *testing.T) {
	cases := []struct {
		name  string
		value string
		taint string
		want  bool
	}{
		{
			name: "analytics pixel stuffs the page URL into the query string",
			value: `<img src="https://tau.collect.igodigital.com/c2/500009217/track_page_view` +
				`?payload=%7B%22title%22%3A%22Income%22%2C%22url%22%3A%22rscantaint%22%7D" width="1">`,
			taint: "rscantaint",
			want:  true,
		},
		{
			name:  "page_path parameter of a telemetry request",
			value: `<img src="https://bat.bing.com/action/0?ti=1&page_path=%2Fa%23rscantaint&spa=Y">`,
			taint: "rscantaint",
			want:  true,
		},
		{
			name:  "real injection: the taint lands straight in HTML text",
			value: `<div>Search results: rscantaint</div>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "real injection: the taint lands in an attribute value but not in the query part of a URL",
			value: `<a href="/profile/rscantaint">go</a>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "real injection: the taint occupies the whole start of the URL, the pseudo-protocol goes through",
			value: `<a href="rscantaint">go</a>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "the path part of the URL, not a query value",
			value: `<img src="https://cdn.example.com/img/rscantaint.png">`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "the taint is not in the value at all",
			value: `<div>nothing here</div>`,
			taint: "rscantaint",
			want:  false,
		},
		{
			name:  "looks like a query string but is not a URL",
			value: `<div>a?b=rscantaint</div>`,
			taint: "rscantaint",
			want:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := taintInsideURLQuery(c.value, c.taint); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}
