package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// Path injection cannot do a string replacement on the original URL: the segment value often also appears in the hostname or in the query string.
func TestInjectPathSegmentTargetsTheRightSegment(t *testing.T) {
	const u = "https://api.example.com/api/api?v=api"
	got := injectPathSegment(u, model.PathSegPrefix+"1", "XX")
	if got != "https://api.example.com/api/XX?v=api" {
		t.Fatalf("replacing segment 1 got %q", got)
	}
	got = injectPathSegment(u, model.PathSegPrefix+"0", "XX")
	if got != "https://api.example.com/XX/api?v=api" {
		t.Fatalf("replacing segment 0 got %q", got)
	}
}

// Appending to a path that ends in a slash must not assemble a double slash.
//
// This one guards a real failure: appending to /p/shop/ produced /p/shop//probe, the server
// normalised the extra slash away and issued a redirect, and a redirect re-encodes the URL,
// so %3C became %253C and the server decoded it as the literal %3C -- a genuine path-type reflection
// was therefore classified as "encoded" and missed.
func TestInjectPathSegmentAppendAvoidsDoubleSlash(t *testing.T) {
	for _, u := range []string{
		"https://x.com/p/shop/",
		"https://x.com/p/shop",
		"https://x.com/",
	} {
		got := injectPathSegment(u, model.PathAppendName, "PROBE")
		if strings.Contains(strings.TrimPrefix(got, "https://"), "//") {
			t.Errorf("%s produced a double slash after appending: %s", u, got)
		}
		if !strings.HasSuffix(got, "/PROBE") {
			t.Errorf("%s became %s after appending, want it to end with /PROBE", u, got)
		}
	}
}

// Only the characters that carry structural meaning in a path are encoded, the rest must arrive verbatim,
// or there is no way to detect whether they really survive in a path context.
func TestEscapePathValueKeepsTestableChars(t *testing.T) {
	raw := "a<b>c\"d'e`f/g" + string([]byte{0x5c}) + "h(i)j{k}l;m=n:o-p+q&r$s*t u,v?w#x%y"
	got := escapePathValue(raw)

	for _, c := range []string{"<", ">", "\"", "'", "`", "(", ")", "{", "}", ";", "=", ":", "-", "+", "&", "$", "*", ","} {
		if !strings.Contains(got, c) {
			t.Errorf("character %q was encoded, it carries no structural meaning in a path and should arrive verbatim: %s", c, got)
		}
	}
	for _, c := range []string{"%2F", "%5C", "%3F", "%23", "%25", "%20"} {
		if !strings.Contains(got, c) {
			t.Errorf("a structural character should be encoded as %s, got: %s", c, got)
		}
	}
}

// An out-of-range segment index returns the URL as is; it must not assemble a mangled URL.
func TestInjectPathSegmentOutOfRange(t *testing.T) {
	const u = "https://x.com/a/b"
	for _, name := range []string{"seg9", "seg-1", "segX", "nonsense"} {
		if got := injectPathSegment(u, name, "P"); got != u {
			t.Errorf("the out-of-range segment name %q should be returned as is, got %s", name, got)
		}
	}
}
