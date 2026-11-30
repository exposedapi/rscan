package crawler

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// Absolute-URL mining.
//
// What it makes up for is a whole class of invisible endpoints: cross-host APIs hard-coded in the
// front end.
//
// jsPathRe requires a URL to start with /, so as soon as the code writes a full URL the regex does
// not recognise it. Measured on four real bundle artifacts, every one of them had this form, and
// all of them carried parameters:
//
//	common.js (portal) https://isale.land.example.com/LCS/?SYAppType=pc&SYPageType=
//	                   https://m.stock.example.com/financeMember/agreement?returnUrl=
//	                   https://m.land.example.com/api/userAgreeStatus
//	title.js  (bns)    //ac.o2.example.com/php/show.php?loc_id=..&func_type=1&v=1&ran=
//	foot.js   (game)   //apps.game.example.com/cmc/cross?serviceId=
//
// Under a wildcard scan these hosts are all within the authorised range, and a parameter like
// returnUrl is exactly the point. The bytes were downloaded long ago, all that was missing is one
// rule that recognises them.
//
// The protocol-relative form //host/path is recognised along with them. On older sites this form is
// even more common than the full one -- foot.js had 13 protocol-relative against 6 full, title.js
// 8 against 1.
//
// There is not a single backslash in the rule, which is deliberate: [.] stands in for \. , [0-9]
// for \d , [[:space:]] for \s. This project has come to grief over backslashes -- between layers of
// editing \\ was swallowed down to \ , a character class lost a closing bracket, and the whole rule
// would not compile. Switching to the equivalent form depends on no layer's escaping at all.
var jsAbsURLRe = regexp.MustCompile(
	`["']((?:https?:)?//(?:[A-Za-z0-9][A-Za-z0-9.-]{0,99}[.][A-Za-z]{2,24}|[0-9]{1,3}(?:[.][0-9]{1,3}){3})(?::[0-9]{2,5})?(?:/[^"'<>[:space:]]{0,300})?)["']`)

// specHosts holds the hosts of specification and licence URLs, which are not endpoints.
//
// These appear extremely often in minified artifacts -- XML namespaces (w3.org/2000/svg),
// structured data (schema.org), licence headers (opensource.org). Without excluding them, every
// script that uses SVG would spit out a w3.org entry first and take up a slot.
var specHosts = map[string]bool{
	"w3.org": true, "www.w3.org": true, "schema.org": true, "www.schema.org": true,
	"purl.org": true, "xmlns.com": true, "ns.adobe.com": true, "json-schema.org": true,
	"gmpg.org": true, "creativecommons.org": true, "www.gnu.org": true,
	"opensource.org": true, "spdx.org": true, "example.com": true,
	"www.example.com": true, "example.org": true, "localhost": true,
}

// The slots for absolute URLs inside a single script.
//
// Counting them separately from maxPathsPerScript is deliberate: if the two shared one pool of
// slots, a script hanging off dozens of CDNs would squeeze out all the relative-path slots -- that
// would be trading an old capability away for a new one, and the net gain could be negative.
// Counted separately, not one of the existing results is lost.
const (
	maxAbsURLsPerScript      = 60
	maxAbsEndpointsPerScript = 40
)

// absURLSkip decides whether an absolute URL is worth keeping.
func absURLSkip(raw string) bool {
	u, err := url.Parse(absScheme(raw))
	if err != nil || u.Host == "" {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if specHosts[host] {
		return true
	}
	// a hostname carrying a template placeholder was concatenated together, it is not a real URL
	if strings.ContainsAny(host, "$%{}+ ") {
		return true
	}
	// a CSP mixes policy names and hashes in; this check is the one that keeps them outside
	if !hostLooksReal(host) {
		return true
	}
	return hasStaticSuffix(u.Path)
}

// hostLooksReal decides whether a hostname looks like a real host.
//
// Two kinds count: domains with a letter top-level domain, and IP addresses.
//
// IPs must be let through, and not for the convenience of the tests -- an internal address
// hard-coded in a script is precisely one of the most valuable reconnaissance leads there is; a
// single http://10.x.x.x/api says an internal service exists that cannot be seen from outside.
// The first draft's "the top-level domain must be letters" cut this whole class away in one stroke,
// and broke scanning by IP along with it: same-origin paths in a CSP were all judged "does not look
// like a host" on 127.0.0.1.
func hostLooksReal(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	i := strings.LastIndexByte(host, '.')
	if i <= 0 || i == len(host)-1 {
		return false
	}
	// a numeric top-level domain is a version number or a truncated IP fragment
	return host[i+1] < '0' || host[i+1] > '9'
}

// absScheme adds a scheme to a protocol-relative URL so that url.Parse can parse it.
func absScheme(raw string) string {
	if strings.HasPrefix(raw, "//") {
		return "https:" + raw
	}
	return raw
}

// MineAbsURLs mines absolute and protocol-relative URLs out of a piece of script or JSON text.
//
// It only cleans up, it makes no scope judgement -- the authorised range is the crawler layer's
// business; keeping this a pure function makes it easy to test.
func MineAbsURLs(js string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range jsAbsURLRe.FindAllStringSubmatch(js, 1200) {
		raw := m[1]
		if seen[raw] || absURLSkip(raw) {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
		if len(out) >= maxAbsURLsPerScript {
			break
		}
	}
	return out
}

// MineAbsEndpoints mines out "the absolute-URL endpoint + the parameters it accepts".
//
// It uses the same criteria as MineEndpoints, it just recognises full URLs. The parameters have two
// sources: the query string the URL literal carries itself, and the "&name=" fragments in the
// stretch of concatenation code right after it -- when the front end builds a URL, the parameter
// names often appear only in the second half.
func MineAbsEndpoints(js string) []MinedEndpoint {
	locs := jsAbsURLRe.FindAllStringSubmatchIndex(js, 1200)
	if len(locs) == 0 {
		return nil
	}

	// Merge by path first and truncate afterwards; the order cannot be reversed.
	//
	// Measured on bing.html: out of 40 slots, go.microsoft.com/fwlink alone took 4 and
	// isale.land.example.com/LCS took 3 -- the same endpoint appearing dozens of times on one
	// page is the norm. Truncate first and the duplicates eat every slot, so not one endpoint
	// from the second half of the page gets in.
	idx := map[string]int{}
	var out []MinedEndpoint
	for k, loc := range locs {
		lit := js[loc[2]:loc[3]]
		if absURLSkip(lit) {
			continue
		}
		path, params := splitPathQuery(lit)
		if path == "" {
			continue
		}
		params = append(params, paramsInWindow(js, loc[1], windowEnd(js, loc[1], locs, k))...)
		params = dedupeStrings(params)
		if len(params) == 0 || allAssetParams(params) {
			continue
		}
		if i, ok := idx[path]; ok {
			out[i].Params = dedupeStrings(append(out[i].Params, params...))
			continue
		}
		if len(out) >= maxAbsEndpointsPerScript {
			continue
		}
		idx[path] = len(out)
		out = append(out, MinedEndpoint{Path: path, Params: params})
	}
	return out
}

// assetParams are the knobs of image/asset transformation APIs.
//
// These are not application entry points, they are a CDN's resizing parameters. Measured on
// bing.html: 25 of the 40 slots were taken by URLs of the
// cdn-dynmedia-1.microsoft.com/is/image/... kind, and the parameters on every one of them were
// resMode,op_usm,wid,hei,qlt,fmt,fit -- all resizing knobs. URLs of this kind have no extension,
// hasStaticSuffix cannot stop them, they can only be recognised from the shape of their parameters.
// The table keeps only the resizing knobs whose shape is utterly unambiguous. It was very nearly
// written too wide: the first draft put in q, w, h, size, format -- and q is the most common search
// parameter in the world, so a ?q= search API would be taken for an image by this rule and dropped
// outright. That is not noise reduction, that is filtering out the most valuable endpoints.
var assetParams = map[string]bool{
	"wid": true, "hei": true, "qlt": true, "fmt": true, "fit": true,
	"resmode": true, "op_usm": true, "op_sharpen": true, "op_brightness": true,
	"op_contrast": true, "dpr": true, "bgc": true,
}

// minAssetParams is the smallest number of parameters needed to trigger this rule.
//
// One more safeguard. The knobs on an image transformation URL have always come in a string --
// in the batch measured there were seven of them throughout
// (resMode,op_usm,wid,hei,qlt,fmt,fit). Requiring at least three means a single-parameter
// endpoint can never be killed by mistake.
const minAssetParams = 3

// allAssetParams decides whether all of an endpoint's parameters are asset transformation knobs.
//
// It requires "all of them" rather than "contains": as soon as one parameter is not in the table,
// this URL accepts something else as well, and that makes it worth keeping. Better to keep too
// much -- the cost of missing one real endpoint is far higher than that of probing one extra image
// URL.
func allAssetParams(params []string) bool {
	if len(params) < minAssetParams {
		return false
	}
	for _, p := range params {
		if !assetParams[strings.ToLower(p)] {
			return false
		}
	}
	return true
}

// windowEnd computes the end point of the onward scan for associated parameters: a fixed window,
// but never reaching past the next URL literal.
func windowEnd(js string, from int, locs [][]int, k int) int {
	end := from + endpointParamWindow
	if k+1 < len(locs) && locs[k+1][0] < end {
		end = locs[k+1][0]
	}
	if end > len(js) {
		end = len(js)
	}
	return end
}

// paramsInWindow finds parameter fragments of the form "&name=" in a stretch of code.
func paramsInWindow(js string, from, end int) []string {
	if end <= from {
		return nil
	}
	var out []string
	for _, m := range paramFragRe.FindAllStringSubmatch(js[from:end], 12) {
		out = append(out, m[1])
	}
	return out
}
