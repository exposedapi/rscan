// Package block recognises the block pages returned by WAFs, CDNs and other protection devices.
//
// Recognising a block is something the scanner must do. Once blocked it can find no
// vulnerability at all, and if it quietly prints "no vulnerabilities found" at that point, the
// user will conclude from it that the target is safe. That conclusion is false, and far more
// dangerous than an outright error -- an error at least makes someone go and check, a false
// safe verdict does not.
package block

import "strings"

// titleMarks are the title signatures of the block pages of the various protection products.
var titleMarks = []string{
	"access denied",
	"forbidden",
	"attention required",
	"just a moment",
	"security check",
	"request blocked",
	"request rejected",
	"are you a robot",
	"captcha",
	"访问被拒绝",
	"请求被拦截",
	"安全验证",
}

// bodyMarks are the typical traces found in the body of a block page.
var bodyMarks = []string{
	"errors.edgesuite.net", // Akamai
	"cloudflare",
	"incapsula",
	"imperva",
	"you don't have permission to access",
	"datadome",
	"mod_security",
	"modsecurity",
	"the requested url was rejected",
	"blocked by",
	"access to this page has been denied",
}

// maxBlockPageSize is the empirical size cap for a block page.
// A normal application page is almost never just one or two thousand bytes, while a block page
// is almost always very short.
const maxBlockPageSize = 1500

// Looks judges whether a page came from a protection device from its content alone, without
// involving the status code.
//
// The verdict must rest on a definite protection-product signature, it cannot rest merely on
// "the page is very short and has no title". A normal 404 page is equally short and equally
// without a title, so judging by size would mistake it for a block, and the scanner would then
// report "blocked by the WAF" against a healthy site and switch off a probe channel that would
// otherwise have worked.
//
// The size check is still kept, but only as a pre-filter: a news item whose body happens to
// mention cloudflare, or an article whose title contains forbidden, should neither of them be
// judged a block page just because a keyword matched.
func Looks(title, body string, bodyLen int) bool {
	if bodyLen <= 0 || bodyLen >= maxBlockPageSize {
		return false
	}
	t := strings.ToLower(title)
	for _, s := range titleMarks {
		if strings.Contains(t, s) {
			return true
		}
	}
	low := strings.ToLower(body)
	for _, s := range bodyMarks {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// LooksHTTP judges whether the response was blocked, taking the HTTP status code into account.
//
// With a status code available the grounds are stronger: a response that is short, has no title
// and on top of that carries status 403 or 429 can basically be settled as coming from a
// protection device. Only this layer dares to use the weak "no title" rule; on the browser side
// the status code is not available, so only a definite protection signature counts there.
func LooksHTTP(status int, body string) bool {
	if len(body) >= maxBlockPageSize {
		return false
	}
	if Looks(ExtractTitle(body), body, len(body)) {
		return true
	}
	switch status {
	// 412 is the default reject code of mod_security and the OWASP CRS,
	// 418 is the code DataDome uses when it blocks a robot; neither carries application semantics.
	case 403, 406, 412, 418, 429, 503:
		return strings.TrimSpace(ExtractTitle(body)) == ""
	}
	return false
}

// asciiLower lowercases the ASCII uppercase letters, and nothing else, in place.
//
// It must be used instead of strings.ToLower: the latter converts by Unicode rules and changes
// the byte length -- a non-UTF-8 byte replaced with U+FFFD swells to three bytes, while the
// Turkish İ gets shorter. Once the length has changed, an index computed on the lowercased copy
// can no longer be used to slice the original string.
//
// Hit for real: host probing fetched a non-UTF-8 response body, 875 bytes grew to over a
// thousand bytes after conversion, the index matched for <title ran past the end of the original
// string, and an outright panic cut the whole scan round short.
// The other direction does not crash, but silently picks out a misplaced title, which is harder
// to notice.
//
// The <title, > and </title> being looked for here are all ASCII, so handling it byte by byte
// is enough and the length necessarily stays unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// ExtractTitle pulls the title text out of HTML, without doing a full parse.
func ExtractTitle(body string) string {
	low := asciiLower(body)
	i := strings.Index(low, "<title")
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(body[i:], '>')
	if j < 0 {
		return ""
	}
	start := i + j + 1
	if start > len(body) {
		return ""
	}
	k := strings.Index(low[start:], "</title>")
	if k < 0 {
		return ""
	}
	return strings.TrimSpace(body[start : start+k])
}
