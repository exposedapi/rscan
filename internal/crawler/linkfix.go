package crawler

import (
	"strings"
)

// This file collects the link spellings that "the browser would follow, we did not", plus the few
// kinds of thing that are "not links at all and should not be followed". All of it merely reads what
// is already in the page bytes more like a browser does, and produces no new request family:
// every URL read out still has to pass collect's scope, IsDangerous, endpoint-signature dedup and slot cap.

// stripURLWhitespace deletes every Tab / newline / carriage return in a URL.
//
// The WHATWG URL spec requires deleting them before parsing (not replacing them with a space), and browsers
// do exactly that: href="/a&#10;b" is /ab.
// Go's url.Parse errors out outright on a control character, so the whole link is lost -- a line break is
// very common in a long link typed by hand or pasted out of Word. The extra step is only taken when one of
// those three characters is really there (the vast majority of URLs have none, so nothing is allocated).
func stripURLWhitespace(s string) string {
	if !strings.ContainsAny(s, "\t\n\r") {
		return s
	}
	return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s)
}

// needsQueryEscape decides whether a browser would encode a given byte in the query string (WHATWG's
// special-query percent-encode set):
// the C0 control characters and space, the double quote, #, the angle brackets, the single quote, plus every byte >= 0x7F.
// '%' is not in the set: an existing %XX is kept as it is and is never double-encoded.
func needsQueryEscape(c byte) bool {
	return c <= 0x20 || c >= 0x7F || c == '"' || c == '#' || c == '<' || c == '>' || c == '\''
}

// encodeRawQuery encodes the bytes that cannot be written raw in a query string into %XX, by the browser's rules.
//
// RawQuery used to be kept as it was: a raw space goes out as a three-token request line of the form
// "GET /z?q=a b HTTP/1.1", the server answers 400 outright, and this page can then never be fetched again
// (its parameters do get registered as injection points, but not one real request is ever made); raw Chinese /
// GBK bytes / angle brackets / quotes are refused just the same by a strict server (a recent Tomcat).
// A browser encodes all of them, and the raw bytes from a GBK page merely turn into %XX.
// A query string that is already written legally is returned as it is, with no allocation.
func encodeRawQuery(q string) string {
	need := false
	for i := 0; i < len(q); i++ {
		if needsQueryEscape(q[i]) {
			need = true
			break
		}
	}
	if !need {
		return q
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(q) + 8)
	for i := 0; i < len(q); i++ {
		c := q[i]
		if needsQueryEscape(c) {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ---------------- custom URL attributes without the data- prefix ----------------

// standardURLAttrs are the URL attribute names HTML itself defines: they have their own handling path (or are deliberately not handled), and do not belong to the custom-attribute tier.
var standardURLAttrs = map[string]bool{
	"src": true, "href": true, "action": true, "formaction": true, "poster": true, "cite": true,
	"data": true, "manifest": true, "ping": true, "xmlns": true, "itemid": true, "longdesc": true,
	"background": true, "usemap": true, "profile": true, "codebase": true, "archive": true,
	"icon": true, "srcset": true, "imagesrcset": true, "itemtype": true, "ng-href": true, "ng-src": true,
}

// customStemAllow holds the "extra allowed words" for custom URL attribute names: words that, beyond
// dataURLNameAllow, were seen in the corpus and point at a read-only endpoint. There is only one right now:
//   - aria: the aria-url on the body of one portal's home page, pointing at the accessible version of the page.
//
// Deliberately only this one. This tier has no data- prefix to pick on, so the name gate can only rely on an
// "accept only what we recognise" allow-list:
// a blocklist alone (skippedDataName) cannot stop unfamiliar verbs of the buyurl / refundurl / poweroffurl kind --
// the third review round used names like data-poweroff-url to prove that a blocklist can never be complete, and the same goes for custom attributes.
// request used to be here as well (the requesturl on the 49 ad slots of one portal's home page), and the review proved it cannot stay: on other sites requesturl / request-url
// is often an action endpoint (/cart/clear, /user/follow/9), and the same word is already not accepted inside data-request-url, so it is not accepted here either.
var customStemAllow = map[string]bool{"aria": true}

// customURLAttr decides whether an attribute name is a "custom URL attribute without the data- prefix":
// requesturl, _src, _url, aria-url, lazy-src ...
//
// Shape: not data-*, not a standard URL attribute, not an event handler, no ':@.[]()*' in the name (framework binding syntax :src / @click / v-bind.x / [src] / (click) / *ngIf),
// ends in url / uri / _src / -src, and is not a bare url / uri.
// There are two name gates, to the same standard as the data-*-url tier (see dataURLExtraAttr):
//
//	main gate    in the name with the suffix removed, every word must be an allowed word (readOnlyDataName's allow-list, plus customStemAllow); no word at all (_src, _url) counts as passing;
//	second gate  skippedDataName: destructive / action / asset words (deleteurl, logouturl, logourl ...) are blocked outright.
//
// The gates on the value (looksLikePath, not a static suffix) sit at the call site.
func customURLAttr(key string) bool {
	return customURLAttrWith(key, customStemAllowed)
}

// customURLAttrWith is the body of customURLAttr, with the main gate (the name word-list decision) supplied by the caller.
// Production code always passes customStemAllowed; tests pass a fake main gate that "lets everything through", to verify that the second gate still blocks on its own (same as dataURLExtraAttrWith).
func customURLAttrWith(key string, stemAllowed func(stem string) bool) bool {
	k := strings.ToLower(key)
	// A bare url= / uri= leaves no name at all to pick on: there is no telling what it points at, so it is not accepted.
	// (Spellings with an underscore or a hyphen, such as _url / _src, also have an empty stem, but those are the idiomatic lazy-loading / data-source spellings, so they pass the name gate as before.)
	if k == "url" || k == "uri" {
		return false
	}
	var stem string
	switch {
	case strings.HasSuffix(k, "_src"), strings.HasSuffix(k, "-src"):
		stem = k[:len(k)-4]
	case strings.HasSuffix(k, "url"), strings.HasSuffix(k, "uri"):
		stem = k[:len(k)-3]
	default:
		return false
	}
	if strings.HasPrefix(k, "data-") || standardURLAttrs[k] || eventHandlerAttr(k) || strings.ContainsAny(k, ":@.[]()*") {
		return false
	}
	stem = strings.TrimRight(stem, "-_")
	// The second gate looks twice: at the whole name (the spelling split by separators, such as log-out-url), and at the stem with the suffix removed (the run-together spelling, such as the logo in logourl).
	return stemAllowed(stem) && !skippedDataName("data-"+k) && !skippedDataName("data-"+stem)
}

// customValueExtraVerbs are the verbs this custom-attribute tier blocks on top of the others, topping up the few common abbreviations routeVerbTokens does not have.
var customValueExtraVerbs = map[string]bool{"close": true, "del": true, "rm": true, "shutdown": true, "poweroff": true}

// customValueHasVerb decides whether the value path of a custom URL attribute contains an "action" word (clear, close, disable ...).
//
// This tier (requesturl, ajaxurl, _src ...) is a newly accepted source, and IsDangerous only knows 13 English keywords, so it cannot stop
// URLs that look like actions, of the /cart/clear2, /account/close2, /panel/disable3 kind. The name gate only looks at the attribute name, not at the value,
// so the value's path is looked at once more: the path is split into letter runs (digits count as separators too: clear2 -> clear), and a match in the verb table means it is not accepted.
// Only this tier is touched, the data-*-url tier is left alone (that is behaviour the original already had). Better to block too much: this tier is an addition in the first place,
// and the URLs blocked extra were not fetched in the original either.
func customValueHasVerb(val string) bool {
	p := val
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if hasVerbToken(p) {
		return true
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if routeVerbTokens[tok] || dataActionWords[tok] || destructiveNameWords[tok] || customValueExtraVerbs[tok] {
			return true
		}
	}
	return false
}

// customStemAllowed is the custom-attribute version of readOnlyDataName: every word in the name (suffix already
// removed) must be in dataURLNameAllow, be a version-number word, or be in customStemAllow; no word at all (_src, _url) counts as passing.
func customStemAllowed(stem string) bool {
	for _, tok := range strings.FieldsFunc(stem, func(r rune) bool { return r == '-' || r == '_' }) {
		if !dataURLNameAllow[tok] && !isVersionToken(tok) && !customStemAllow[tok] {
			return false
		}
	}
	return true
}

// ---------------- unrendered template placeholders ----------------

// looksPlaceholder decides whether a raw href is a placeholder left behind by a client-side template that was not rendered (or failed to render):
// {{id}}, ${link}, <%= url %>, undefined, null, NaN, [object Object].
// These are not URLs: they parse out as /undefined or /%7B%7Bid%7D%7D, requesting them only gets a 404, and they also register a pile of path injection points on junk paths.
func looksPlaceholder(raw string) bool {
	t := strings.TrimSpace(raw)
	if len(t) <= 15 { // the longest one, "[object Object]", is 15 characters
		switch strings.ToLower(t) {
		case "undefined", "null", "nan", "[object object]":
			return true
		}
	}
	// the vast majority of URLs contain none of these characters, so a single scan lets them through
	if !strings.ContainsAny(t, "{}$<%") {
		return false
	}
	return strings.Contains(t, "{{") || strings.Contains(t, "}}") || strings.Contains(t, "${") ||
		strings.Contains(t, "<%") || strings.Contains(t, "%7B%7B") || strings.Contains(t, "%7b%7b")
}
