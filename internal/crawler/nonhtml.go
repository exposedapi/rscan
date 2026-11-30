package crawler

import (
	"net/url"
	"strings"

	"github.com/r1s1226/rscan/internal/httpx"
)

// Mining non-HTML responses.
//
// This tops up a self-contradictory spot: the crawler spends effort finding the API URLs, queueing them, sending the requests,
// and then, once the response is back, takes one look at a Content-Type that is not HTML and throws the whole response body away.
//
// And the runtime requests the renderer captures are almost all JSON APIs -- that is the most valuable batch of URLs there is,
// and the responses they bring back spell out the next page's URL, the URLs of the related resources, and a whole set of URLs only the
// backend knows. The request has already been sent, the money has already been spent, all that is left is to read it.

// maxNonHTMLMineBytes is the cap on how many bytes of a single non-HTML response take part in the mining.
//
// An API response is occasionally a list export of several megabytes, and scanning all of it does not pay off -- the useful URLs
// are basically all near the front, and the back half of the list is the same template over again.
const maxNonHTMLMineBytes = 2 << 20

// minableBody decides whether a response body is worth mining as text.
//
// There will be no URLs inside an image, a font or an archive, and scanning them as text only burns CPU for nothing.
func minableBody(contentType string) bool {
	ct := strings.ToLower(contentType)
	for _, k := range []string{"json", "javascript", "ecmascript", "text/plain", "text/csv"} {
		if strings.Contains(ct, k) {
			return true
		}
	}
	return false
}

// The backslash. Written straight into a literal it is easily swallowed by editing through several layers, and this project
// has already come to grief over exactly that once, in an injected script -- the escape was lost, the whole script silently
// stopped working, one real scan went from over three hundred findings down to zero, and not one error was printed the whole
// time. Hard-coded by character code, so it depends on no layer's escaping.
var backslash = string(rune(92))

// jsonURLUnescaper restores URLs that were escaped inside JSON to their normal form.
//
// Both kinds of escaping have to be handled:
//
//	\/     a great many JSON serialisers escape the / away, "https:\/\/api.x.com\/v1"
//	& Go's encoding/json turns & into this by default, so the second parameter in "?a=1&b=2"
//	       cannot be matched at all
//
// Without restoring them, not one URL regex matches -- it is not that less is mined, it is that the whole block is invisible.
var jsonURLUnescaper = strings.NewReplacer(
	backslash+"/", "/",
	backslash+"u0026", "&",
	backslash+"u003d", "=",
	backslash+"u003f", "?",
	backslash+"u002f", "/",
)

// MineNonHTMLText mines the URLs and endpoints out of a piece of non-HTML text.
//
// Kept a pure function so it is easy to test: the scope decision and the injection-point registration both sit in the crawler layer.
func MineNonHTMLText(text string) (paths []string, endpoints []MinedEndpoint) {
	if text == "" {
		return nil, nil
	}
	if len(text) > maxNonHTMLMineBytes {
		text = text[:maxNonHTMLMineBytes]
	}
	text = jsonURLUnescaper.Replace(text)

	paths = append(paths, MinePaths(text)...)
	paths = append(paths, MineAbsURLs(text)...)
	endpoints = append(endpoints, MineEndpoints(text)...)
	endpoints = append(endpoints, MineAbsEndpoints(text)...)
	return paths, dedupeEndpoints(endpoints)
}

// mineNonHTML reads one non-HTML response, returns the URLs in it that are worth following further,
// and registers the "endpoint + parameter" pairs it read as injection points.
func (c *Crawler) mineNonHTML(base *url.URL, resp *httpx.Response) []string {
	if resp == nil || len(resp.Body) == 0 || !minableBody(resp.ContentType) {
		return nil
	}
	return c.mineBodyText(base, resp)
}

// looksLikeJSONBody decides whether the response body starts with { or [ once the BOM and the leading whitespace are removed.
//
// This tops up the "the content type lies" class: an old backend, or the default configuration of certain frameworks, sends a
// JSON API out as text/html. resp.IsHTML() only looks at the Content-Type, so a response like that goes through HTML parsing --
// the whole JSON is taken for a single text node, and not one of the next-page URLs, related resources or parameter names inside
// it is visible, while mineNonHTML, because "it is HTML", is never called at all.
//
// Accepting only a first effective character of { or [, and no other shape, is deliberate: a real HTML page starts with <
// (or with a doctype / a comment), is never reached by this check, and its parse result does not change by a single byte.
// Only the beginning is looked at: at most maxJSONSniffBytes (1024) leading whitespace bytes are skipped and the verdict is
// reached at the first effective character, the whole text is never scanned, and the check itself costs nothing.
func looksLikeJSONBody(body []byte) bool {
	b := body
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b = b[3:] // UTF-8 BOM
	}
	for i := 0; i < len(b) && i < maxJSONSniffBytes; i++ {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			return true
		}
		return false
	}
	return false
}

// maxJSONSniffBytes is the largest number of leading whitespace bytes skipped while deciding "does this look like JSON".
//
// A normal JSON response starts with at most a few newlines; a response body whose { only turns up after a thousand
// whitespace characters will not be API output, and is not worth reading any further for.
const maxJSONSniffBytes = 1024

// mineBodyText mines the response body as text and returns the URLs in it that are worth following further.
//
// Split out of mineNonHTML so that the two paths, "the content type is non-HTML" and "the content type lies but the shape is JSON",
// share one and the same mining, instead of each mining its own way and drifting further apart with every change.
func (c *Crawler) mineBodyText(base *url.URL, resp *httpx.Response) []string {
	paths, endpoints := MineNonHTMLText(resp.Text())
	for _, e := range endpoints {
		c.pointsFromMinedEndpoint(base, e)
	}

	var out []string
	seen := map[string]bool{}
	for _, p := range paths {
		abs := resolve(base, p)
		if abs == "" || seen[abs] {
			continue
		}
		seen[abs] = true
		out = append(out, abs)
	}
	if len(out) > 0 || len(endpoints) > 0 {
		c.Log("API response %s: read out %d URLs, %d endpoints",
			shortenURL(resp.URL), len(out), len(endpoints))
	}
	return out
}

// unescapeIfJSON only restores the escaping when the content really is JSON.
//
// Modern frameworks stuff the whole initial state into a <script type="application/json"> in the page
// (Next.js's __NEXT_DATA__, Nuxt's __NUXT__ and so on), and inside it sits a complete set of
// API URLs and routes -- JSON-escaped, at that, so not one URL regex matches.
//
// Accepting only content that starts with { or [ is necessary; the escaping must not be restored for every inline script
// alike: regex literals like /https:\/\// are everywhere in real JS,
// and replacing them across the board would break the code itself.
func unescapeIfJSON(s string) string {
	t := strings.TrimLeft(s, " \t\r\n")
	if t == "" || (t[0] != '{' && t[0] != '[') {
		return s
	}
	return jsonURLUnescaper.Replace(s)
}
