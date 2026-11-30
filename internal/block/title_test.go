package block

import (
	"strings"
	"testing"
)

// Extracting the title must not crash just because the response body is not valid UTF-8.
//
// This one guards a real crash: during the host probing stage a non-UTF-8 response body was
// fetched, ExtractTitle first made a lowercased copy with strings.ToLower and then looked for
// indexes on that copy, and ToLower replaces every illegal byte with U+FFFD, three bytes each
// -- the 875-byte original string grew to over a thousand bytes after conversion, the computed
// index ran past the end of the original string, body[i:] panicked outright, and the whole
// scan round was cut off on the spot.
//
// The other direction has the same problem: the Turkish İ gets shorter when lowercased, which
// does not crash at that point, but silently picks out a misplaced title, which is harder to
// notice than a crash.
func TestExtractTitleSurvivesNonUTF8(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "non-UTF-8 bytes before the title",
			body: strings.Repeat("\xff\xfe", 400) + "<TITLE>Blocked</TITLE>",
			want: "Blocked",
		},
		{
			name: "non-UTF-8 bytes after the title",
			body: "<title>Access Denied</title>" + strings.Repeat("\x80\x81", 400),
			want: "Access Denied",
		},
		{
			name: "the whole response body is binary",
			body: strings.Repeat("\xff\xfe\x00\x01", 300),
			want: "",
		},
		{
			name: "lowercasing-shortens character before the title",
			body: strings.Repeat("İ", 400) + "<TITLE>Forbidden</TITLE>",
			want: "Forbidden",
		},
		{
			name: "mixed-case tag",
			body: "<HtMl><TiTlE>  Just a moment  </TiTlE>",
			want: "Just a moment",
		},
		{
			name: "the title keeps its original case",
			body: "<title>ACCESS Denied</title>",
			want: "ACCESS Denied",
		},
		{
			name: "title tag with an attribute",
			body: `<title lang="en">Attention Required</title>`,
			want: "Attention Required",
		},
		{
			name: "opening tag only, no closing tag",
			body: "<title>no ending",
			want: "",
		},
		{
			name: "no title",
			body: "<html><body>hello</body></html>",
			want: "",
		},
		{
			name: "empty response body",
			body: "",
			want: "",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A crash takes the whole test process down, so no extra recover is needed here --
			// the panic itself is the failure.
			got := ExtractTitle(c.body)
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The block verdict layer must also be able to swallow a binary response body.
//
// The host probing stage can fetch anything at all -- images, undecompressed content,
// responses whose protocol does not match. None of that should crash the scanner, and still
// less should it be misjudged as a block page.
func TestLooksHTTPSurvivesBinaryBody(t *testing.T) {
	bodies := []string{
		strings.Repeat("\xff\xfe", 400),
		strings.Repeat("\x00", 800),
		"\x89PNG\r\n\x1a\n" + strings.Repeat("\xde\xad\xbe\xef", 200),
	}
	for _, status := range []int{200, 403, 429, 503} {
		for _, b := range bodies {
			if LooksHTTP(status, b) && status == 200 {
				t.Errorf("a binary response with status %d should not be judged a block page", status)
			}
		}
	}
}

// asciiLower must never change the byte length -- the whole fix rests on this one point.
func TestASCIILowerPreservesLength(t *testing.T) {
	inputs := []string{
		"ABCdef123",
		strings.Repeat("\xff\xfe", 100),
		"İİİ",                          // Turkish capital I with dot: ToLower makes it shorter
		"K",                            // Kelvin sign: ToLower makes it shorter
		"<TITLE>x</TITLE>\xff\xfe\x00", // mixed
	}
	for _, in := range inputs {
		if got := asciiLower(in); len(got) != len(in) {
			t.Errorf("input %d bytes, output %d bytes -- the length must stay unchanged", len(in), len(got))
		}
	}
	if got := asciiLower("ABC"); got != "abc" {
		t.Errorf("ASCII uppercase should be lowercased, got %q", got)
	}
	// Non-ASCII bytes must be kept verbatim, untouched
	const raw = "\xff\xfe\xc3\x89"
	if got := asciiLower(raw); got != raw {
		t.Errorf("non-ASCII bytes should be kept verbatim, got %q", got)
	}
}
