package scanner

import "testing"

// When the taint lands in the query string of a URL, actual confirmation is required; it must not be reported just because it "flowed into a sink".
//
// This one guards against a whole class of false positive: the site splices the current page URL
// into telemetry reports, logs and redirect parameters, so any query parameter at all "flows into
// some sink" -- change the parameter name and you get one more finding,
// while the problem is not in the parameter at all.
//
// The criterion used to recognise only the form with :// in it. Measured on dongchedi.com, two
// shapes were missed: hm.baidu.com/hm.gif?... with the protocol left off, and the page URL
// percent-encoded and then stuffed into a parameter of another URL (u=https%3A%2F%2F...) -- there is no :// anywhere in the whole string.
// One page therefore reported five Medium findings, each under a different parameter name.
func TestTaintInsideURLQueryCoversSchemelessAndEncoded(t *testing.T) {
	const T = "rsTAINT"
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{
			"query string with a protocol",
			`fetch("https://log.example.com/collect?u=page&ref=` + T + `")`,
			true,
		},
		{
			"query string with the protocol left off",
			`return (["hm.baidu.com/hm.gif?cc=1&v=1.3.2&u=` + T + `"])`,
			true,
		},
		{
			"the page URL percent-encoded and then stuffed into a parameter",
			`return (["hm.baidu.com/hm.gif?ww=758&u=https%3A%2F%2Fwww.a.com%2F%3Fq%3D` + T + `"])`,
			true,
		},
		{
			"the taint is before the question mark, so it does not count as landing in the query string",
			`fetch("https://log.example.com/` + T + `/collect?u=page")`,
			false,
		},
		{
			"just a sentence with a question mark, not a URL",
			`el.innerHTML = "Are you sure? what you typed is ` + T + `"`,
			false,
		},
		{
			"no equals sign after the question mark, does not look like a query string",
			`el.innerHTML = "a.b? ` + T + `"`,
			false,
		},
		{
			"the taint is separated off by a quote, so it does not count as the same string",
			`el.innerHTML = "https://a.com/x?u=1" + "` + T + `"`,
			false,
		},
		{
			"the taint is not in it at all",
			`fetch("https://log.example.com/collect?u=page")`,
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := taintInsideURLQuery(c.value, T); got != c.want {
				t.Errorf("classified as %v, want %v", got, c.want)
			}
		})
	}
}

// A position that really can escape must not be swallowed by this criterion.
//
// The criterion only "requires actual confirmation", it does not "discard outright". But for the
// query string probe, not being able to confirm in recon mode amounts to not reporting, so
// judging even a little too broadly drags real findings down with it.
// Once the taint crosses a quote boundary it is no longer the same string and must be let through.
func TestGenuineEscapeIsNotSwallowed(t *testing.T) {
	const T = "rsTAINT"
	// the taint closes the quote and then starts a new stretch, this is a shape that really does go through
	if taintInsideURLQuery(`el.innerHTML = "<a href='/s?q=1'>x</a>"; alert("`+T+`")`, T) {
		t.Error("the taint has already crossed the quote boundary, it should not count as landing in the query string")
	}
	// the taint lands in a stretch of pure code, nothing to do with a URL
	if taintInsideURLQuery(`eval("var x="+`+T+`)`, T) {
		t.Error("a bare code position should not count as landing in the query string")
	}
}
