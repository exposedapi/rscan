// Package crawler is responsible for discovering injectable entry points.
//
// An enterprise site easily has tens of thousands of URLs, but the genuinely different
// "endpoints" are usually only a few hundred.
// Endpoint signatures are used here to merge them: /product/1?id=1 and /product/2?id=2 are scanned
// only once, otherwise the same piece of template code would be tested thousands of times over and
// the request budget would be wasted entirely on duplicated work.
package crawler

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// Session tokens written into the path.
//
// A servlet container rewrites the session ID into every single link when the client carries no Cookie
// (/list;jsessionid=8F3A...), while ASP.NET's cookieless session looks like /(S(xxxx))/list.aspx.
// The crawler has no cookie jar, so the server may hand out a brand-new URL for the same page in every
// response -- to the dedup key they are all "new pages", every one of them has to be fetched and every
// one of them grows new path injection points,
// multiplied by as many links as the site has.
//
// But the token cannot simply be stripped away either: the crawler has no cookie jar, so the token is
// its only session continuity.
// On a real Tomcat, once the session is established every link resends the same ID, and the server-side
// session state ("you have to have seen /list before /private lets you in") is carried on by it. Strip
// the token out of the URLs that are to be fetched and the whole private area turns into 403s, losing
// the query parameters inside it along with them. So the token only takes part in the "dedup key":
//
//   - stripSessionTokens removes the token entirely, and is only for archive URLs (tokens in the
//     archives expired long ago);
//   - sessionKey only blanks the token's value to a fixed placeholder and keeps the structure. The form
//     with a token and the form without one are therefore two different keys -- a request without a
//     token has no session and cannot stand in for the one with a token.
//
// The key is only used to tell duplicates apart; fetching and registering injection points always use
// the URL exactly as the server gave it.
//
// Both regexes are deliberately written very narrowly: they recognise only the known session names
// (jsessionid and the like) and ASP.NET's (S|A|F|X)(...) structure, and never touch generic ";a=b"
// matrix parameters -- those are the application's own semantics, and removing them would mix
// different resources into one.
var (
	sessionParamRe     = regexp.MustCompile(`(?i);(?:jsessionid|phpsessid|sessionid|sessid|cfid|cftoken)=[^/?#;]*`)
	aspnetCookielessRe = regexp.MustCompile(`/\((?:[SAFX]\([^)]*\))+\)`)
)

// aspnetKeyShape is the fixed form of the ASP.NET cookieless token segment inside sessionKey.
// The segment itself is kept (the segment count does not change, so the path-shape key does not shift),
// only the session ID inside it is gone.
const aspnetKeyShape = "/(S())"

// stripSessionTokens removes the session tokens from the path part of a URL and returns the rest
// unchanged.
// The result should only be used where "the token no longer has any value" (archive URLs); a URL that
// is to be fetched must not pass through it.
func stripSessionTokens(raw string) string {
	return rewriteSessionTokens(raw, false)
}

// sessionKey returns the "dedup key" of a URL: the values of the session tokens in the path are
// blanked, the rest is unchanged.
// A URL without a token is returned unchanged (the same string, no allocation), so on a site without
// tokens, deduplicating by key and deduplicating by the URL directly are exactly equivalent.
//
//	/list;jsessionid=8F3A  ->  /list;jsessionid=
//	/(S(lit3py55))/a.aspx  ->  /(S())/a.aspx
//
// The return value is only used for comparison, and must never be requested or registered as an
// injection point.
func sessionKey(raw string) string {
	return rewriteSessionTokens(raw, true)
}

// rewriteSessionTokens rewrites the session tokens in the path part of a URL: when keepShape is false
// it removes them entirely, when true it only blanks the value to a placeholder.
//
// Only the path is handled, the query string and the fragment are left alone: ";jsessionid=" is the
// path-parameter form; in a query string it is something else, and the value there may also be followed
// by an &, which the regex would eat along with it.
// On the hot path almost no URL contains a token, so a substring check blocks them first and the regex
// is never entered.
func rewriteSessionTokens(raw string, keepShape bool) string {
	end := strings.IndexAny(raw, "?#")
	if end < 0 {
		end = len(raw)
	}
	path := raw[:end]
	if strings.IndexByte(path, ';') < 0 && !strings.Contains(path, "/(") {
		return raw
	}
	var clean string
	if keepShape {
		clean = sessionParamRe.ReplaceAllStringFunc(path, func(m string) string {
			return m[:strings.IndexByte(m, '=')+1] // keep only ";name="
		})
		clean = aspnetCookielessRe.ReplaceAllLiteralString(clean, aspnetKeyShape)
	} else {
		clean = sessionParamRe.ReplaceAllString(path, "")
		clean = aspnetCookielessRe.ReplaceAllString(clean, "")
	}
	if clean == path {
		return raw
	}
	return clean + raw[end:]
}

// normalizeURL strips the fragment and tidies up the path, for crawl deduplication.
// Session tokens are kept as they are: see sessionKey.
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	// The hostname is case-insensitive: HTTP://EX.COM/a and ex.com/a are the same page, which used to be two different dedup keys, so the same page was fetched twice and the signature was split into two as well.
	u.Host = strings.ToLower(u.Host)
	// Bare spaces / quotes / angle brackets / non-ASCII bytes in the query string are encoded to %XX the way a browser does (existing %XX is left alone, see encodeRawQuery):
	// sent as they are they make a malformed request line, the server answers 400, and this page is never fetched at all.
	u.RawQuery = encodeRawQuery(u.RawQuery)
	if u.Path == "" {
		u.Path = "/"
	}
	// normalise the default-port form
	if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
		u.Host = u.Hostname()
	}
	return u.String()
}

// digitsToPlaceholder replaces the all-digit segments in a path with a placeholder.
// /order/10086/detail and /order/10087/detail run the same piece of code, there is no need to scan both.
func digitsToPlaceholder(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		allDigit := true
		for k := 0; k < len(s); k++ {
			if s[k] < '0' || s[k] > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			segs[i] = "{n}"
			continue
		}
		// A hexadecimal string is usually an ID or a hash.
		//
		// The length threshold used to be set at 32, which missed a whole class of them: measured on a
		// real site, its image service used 25-character upper-case hexadecimal IDs, every one of which
		// counted as a separate endpoint, and a single servlet alone blew up into more than five
		// thousand injection points. Judging from eight characters up is enough; a real path segment is
		// rarely pure hexadecimal and longer than eight characters as well.
		if len(s) >= 8 && isHex(s) {
			segs[i] = "{hash}"
			continue
		}
		if isUUID(s) {
			segs[i] = "{uuid}"
			continue
		}
		if looksRandom(s) {
			segs[i] = "{tok}"
			continue
		}
		// For a segment that none of the above recognised, three common "numbered page" forms are
		// checked. Putting this last is deliberate: only segments that used to be let through unchanged
		// are rewritten, and no existing normalisation result changes by a single byte.
		segs[i] = foldIDShapes(s)
	}
	return strings.Join(segs, "/")
}

// numericPageExts holds the extensions recognised for the "<digits>.<extension>" kind of numbered page.
// Only the common suffixes of content sites that publish pages by number are accepted; an extension that
// is not recognised (.js, .css, .pdf ...) is let through unchanged.
var numericPageExts = map[string]bool{
	"html": true, "htm": true, "shtml": true, "shtm": true,
	"asp": true, "aspx": true, "php": true, "jsp": true,
}

// minIDSuffixDigits is how many digits the number in "name_number" must have at least to count as an ID.
// From three up: one or two digits (-2, _10) are mostly page numbers or version numbers, genuinely
// different things; three or more is basically an auto-increment primary key, the kind detail pages have
// thousands of.
const minIDSuffixDigits = 3

// foldIDShapes folds the "numbered page" forms inside one path segment into a placeholder, and returns
// it unchanged when it recognises nothing.
//
// This is an extension of the numeric-ID normalisation in digitsToPlaceholder, with the same crawl
// strategy (the first few instances are fetched as usual, the rest only have their injection points
// registered), only filling in the three forms that used to be missed. Measured in the archives of
// content sites, each of them can blow up into hundreds or thousands of "distinct endpoints" while the
// same template sits behind them:
//
//	12345.html            pure number + extension (/news/12345.html)
//	2026-09-05, 2026-09   ISO date (calendars, archives by month)
//	fusionConference_1082 name + separator + number (some-title-20687, article_1082.html)
//
// The third form keeps the name in front: some-title-{n} and other-title-{n} are still two endpoints,
// only those whose names are exactly the same and that differ only in the number are merged together,
// so different handlers are never mixed into one.
func foldIDShapes(s string) string {
	// <digits>.<extension>
	if dot := strings.IndexByte(s, '.'); dot > 0 && isAllDigits(s[:dot]) && numericPageExts[strings.ToLower(s[dot+1:])] {
		return "{n}" + s[dot:]
	}
	if isISODate(s) {
		return "{date}"
	}
	// name + [-_] + a number of at least three digits, optionally ending in .htm/.html
	end := len(s)
	switch {
	case hasSuffixFold(s, ".html"):
		end -= len(".html")
	case hasSuffixFold(s, ".htm"):
		end -= len(".htm")
	}
	i := end
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	// i >= 2: there is at least one more character in front of the separator, a bare "-123" does not count as "name_number"
	if end-i < minIDSuffixDigits || i < 2 || (s[i-1] != '-' && s[i-1] != '_') {
		return s
	}
	return s[:i] + "{n}" + s[end:]
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasSuffixFold(s, suffix string) bool {
	return len(s) > len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// isISODate judges whether a path segment is YYYY-MM or YYYY-MM-DD.
// The year is limited to 19xx/20xx, the month to 01-12, the day to 01-31: holding it a little tighter
// keeps a code such as 4000-12 from being taken for a date.
func isISODate(s string) bool {
	if len(s) != 7 && len(s) != 10 {
		return false
	}
	num := func(from, to int) int {
		n := 0
		for k := from; k < to; k++ {
			if s[k] < '0' || s[k] > '9' {
				return -1
			}
			n = n*10 + int(s[k]-'0')
		}
		return n
	}
	if y := num(0, 4); y < 1900 || y > 2099 || s[4] != '-' {
		return false
	}
	if m := num(5, 7); m < 1 || m > 12 {
		return false
	}
	if len(s) == 7 {
		return true
	}
	d := num(8, 10)
	return s[7] == '-' && d >= 1 && d <= 31
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// endpointSignature builds the endpoint signature: method + normalised path + sorted parameter names.
// Parameter values do not take part in the signature, because a different value does not mean a
// different code path.
func endpointSignature(method, rawURL string, paramNames []string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return method + " " + rawURL
	}
	names := append([]string(nil), paramNames...)
	sort.Strings(names)
	return strings.ToUpper(method) + " " + u.Host + digitsToPlaceholder(u.Path) + " [" + strings.Join(names, ",") + "]"
}

// paramNamesOf collects all the parameter names on one request.
func paramNamesOf(r *model.Request) []string {
	var out []string
	if u, err := url.Parse(r.URL); err == nil {
		for k := range u.Query() {
			out = append(out, k)
		}
	}
	for k := range r.Params {
		out = append(out, k)
	}
	return out
}

// newRequest builds a request carrying the default request headers.
func newRequest(method, rawURL string) *model.Request {
	return &model.Request{
		Method:   strings.ToUpper(method),
		URL:      rawURL,
		Headers:  http.Header{},
		BodyKind: model.BodyNone,
		Params:   map[string][]string{},
	}
}

// stripFragmentURL strips the fragment off a URL, to be used as the stable key of the page.
func stripFragmentURL(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// maxPagesPerEndpoint is the maximum number of instances fetched for one and the same endpoint.
//
// A content site easily has tens of thousands of detail pages, but they are rendered by the same
// template, and scanning the first one and scanning the ten-thousandth give exactly the same
// conclusion. Without a limit, the page budget is eaten up entirely by one kind of page, and the
// genuinely different entry points on the site never get a turn at all.
const maxPagesPerEndpoint = 3

// MaxPagesPerEndpoint is an exported copy of maxPagesPerEndpoint, only for the engine to report this
// number in the coverage notice.
const MaxPagesPerEndpoint = maxPagesPerEndpoint

// queryNamesOf returns the query parameter names on a URL.
func queryNamesOf(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var out []string
	for k := range u.Query() {
		out = append(out, k)
	}
	return out
}

// isUUID judges whether a path segment is a UUID.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			l := c | 0x20
			if !((c >= '0' && c <= '9') || (l >= 'a' && l <= 'f')) {
				return false
			}
		}
	}
	return true
}

// looksRandom judges whether a path segment looks like a random token.
//
// The criterion is that it contains upper-case letters, lower-case letters and digits at the same time
// and is long enough. A path segment that means something to the application is almost always a
// single-case word or a phrase joined by hyphens, and does not look like this.
// If this kind of segment is not normalised, every random ID counts as a separate endpoint, and a few
// thousand /c/xxxx/yyyy in the archives fill the endpoint budget up.
func looksRandom(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	// An all-letter camel-case word string (ForgotPasswordConfirmation) is the name of a .NET-style
	// extensionless handler; every such name is a separate real endpoint, not a random token, and
	// folding it into {tok} would make everything from the 4th one on unfetchable.
	// Only all-letter strings where "each word = one upper-case letter + at least two lower-case
	// letters" are exempted, those containing digits are still folded by the rules below;
	// each name forms its own signature and is still held to maxPagesPerEndpoint pages per signature.
	if isCamelWords(s) {
		return false
	}
	var upper, lower, digit int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		case c == '-' || c == '_':
			// hyphens and underscores are common in a normal slug, so once one shows up it is not taken for a random string
			return false
		default:
			return false
		}
	}
	// all three kinds of character are present, which means it is not a natural word
	if upper > 0 && lower > 0 && digit > 0 {
		return true
	}
	// mixed case and long enough
	if upper >= 2 && lower >= 2 && len(s) >= 16 {
		return true
	}
	// Long enough and with a fair share of digits. A path segment that means something to the
	// application rarely looks like this, while auto-increment IDs of every kind, concatenated
	// timestamps and short hashes all land here.
	return len(s) >= 12 && digit >= 3
}

// hostOfURL takes the hostname out of a URL, to be used as the key of the per-host limit.
func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// IsWildcard judges whether a target uses the wildcard form, for example *.example.com.
func IsWildcard(target string) bool {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	return strings.HasPrefix(t, "*.")
}

// WildcardDomain takes the domain part out of a wildcard target.
func WildcardDomain(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimPrefix(t, "*.")
	t = strings.TrimSuffix(t, "/")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// isCamelWords judges whether s matches ^([A-Z][a-z]{2,}){2,}$.
func isCamelWords(s string) bool {
	words, i := 0, 0
	for i < len(s) {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
		i++
		lower := 0
		for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
			i++
			lower++
		}
		if lower < 2 {
			return false
		}
		words++
	}
	return words >= 2
}
