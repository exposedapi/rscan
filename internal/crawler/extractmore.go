package crawler

import (
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

// This file collects one and the same kind of thing: entries whose bytes have already been
// downloaded, but which we never read out of them.
//
// Measured it once -- built a page holding eight link-carrying constructs of HTML and fed it to the
// extractor, which recognised only two of them.
// The ones it missed are not odds and ends: formaction misses a whole POST endpoint with
// parameters, an inline event handler misses a front-end-driven navigation, noscript misses a whole
// no-script page set.
// None of these costs one extra request; it is purely a few more looks at the bytes we already have.

// formOverrideCap caps how many formaction variants a single form may derive.
//
// A form carrying a dozen buttons is usually a toolbar, but the case where they point at different
// back-end endpoints really does exist (save / save as / export / delete each going their own way).
// Take six: enough to cover the usual handful of operations, without letting one page blow the crawl
// queue open.
const formOverrideCap = 6

// formOverrides finds the buttons in a form that override the submit target.
//
// In the HTML specification button and input[type=submit|image] may carry formaction, and on submit
// it overrides the form's own action. Which is to say that one and the same set of fields can in
// fact reach several different endpoints, while the page holds only one <form> tag.
// A crawler that looks only at form.action sees one of the endpoints in that set.
//
// formmethod is read out along with it: the case where the form says GET and the button says POST is
// very common, and if the method is wrong the request mostly gets turned away outright, which
// amounts to not scanning. The same goes for formenctype (whether it is multipart decides the format
// of the request body).
//
// Ownership follows the specification: a descendant button that says form=some other form does not
// belong to this form; a button written outside the form whose form= points here does
// (when own is nil, only descendants are considered). A few kinds of button produce no variant: those
// whose label is of the destructive class (Delete / 删除 ..., the same yardstick as formIsDestructive --
// it hits a delete endpoint, it just happens to carry no dangerous word in the URL) and those with
// formmethod=dialog (they send no request).
func formOverrides(base *url.URL, n *html.Node, own *formOwn) []*Form {
	var out []*Form
	seen := map[string]bool{}

	consider := func(x *html.Node) {
		if len(out) >= formOverrideCap || !submitsForm(x) {
			return
		}
		raw, ok := attr(x, "formaction")
		if !ok || strings.TrimSpace(raw) == "" {
			return
		}
		act := resolve(base, raw)
		if act == "" {
			return
		}
		name, _ := attr(x, "name")
		if destructiveText(submitLabel(x, name)) {
			return
		}
		method := ""
		if v, ok := attr(x, "formmethod"); ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "post":
				method = "POST"
			case "dialog":
				return
			default:
				method = "GET"
			}
		}
		key := method + " " + act
		if seen[key] {
			return
		}
		seen[key] = true
		ov := &Form{Action: act, Method: method}
		if v, ok := attr(x, "formenctype"); ok {
			ov.Enctype = strings.ToLower(strings.TrimSpace(v))
		}
		out = append(out, ov)
	}

	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if len(out) >= formOverrideCap {
			return
		}
		if x.Type == html.ElementNode {
			switch strings.ToLower(x.Data) {
			case "button", "input":
				if !own.foreign(x, n) {
					consider(x)
				}
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	for _, x := range own.attached(n) {
		if x.Data == "button" || x.Data == "input" {
			consider(x)
		}
	}
	return out
}

// submitsForm decides whether clicking this element will submit the form.
//
// A button defaults to type=submit, so one with no type written counts as submitting;
// one that says button or reset does not -- the browser pays no attention at all to a formaction on
// that kind of button, and following it to make a request conjures an endpoint out of thin air that
// does not exist.
func submitsForm(x *html.Node) bool {
	t, has := attr(x, "type")
	t = strings.ToLower(strings.TrimSpace(t))
	if strings.EqualFold(x.Data, "button") {
		return !has || t == "submit"
	}
	return t == "submit" || t == "image"
}

// applyOverride copies out a new form using the variant's action/method.
//
// The fields have to come along as a whole set, and it has to be a deep copy. If they share one and
// the same map, filling a probe value into some variant later changes the original form at the same
// time, and the scans of the two endpoints contaminate each other.
func applyOverride(baseForm *Form, ov *Form) *Form {
	f := &Form{
		Method:  baseForm.Method,
		Action:  ov.Action,
		Enctype: baseForm.Enctype,
		// the submit counts come along with the fields, so that calling formIsDestructive on the variant uses the same yardstick as on the original form
		submitTotal:  baseForm.submitTotal,
		submitBenign: baseForm.submitBenign,
		// the variant and the original form are different actions of one and the same form; this piece of evidence is carried along only to keep the fields complete.
		//
		// Today it cannot change any verdict: applyOverride is called only after formIsDestructive(original form) is false,
		// and the variant's submitTotal / submitBenign are copied verbatim, so judging the variant once more necessarily gives the same result.
		// Carrying it is so that the yardstick does not drift when some other caller later judges a variant on its own -- do not take it to mean that it plugs some bypass.
		deadDestructive: baseForm.deadDestructive,
		Fields:          make(map[string]string, len(baseForm.Fields)),
		Order:           append([]string(nil), baseForm.Order...),
	}
	if ov.Method != "" {
		f.Method = ov.Method
	}
	if ov.Enctype != "" {
		f.Enctype = ov.Enctype
	}
	for k, v := range baseForm.Fields {
		f.Fields[k] = v
	}
	return f
}

// eventHandlerAttr decides whether an attribute name is an inline event handler.
//
// It does not enumerate the individual event names. Starting with on and then nothing but letters:
// that shape itself is used only by event handlers, whereas enumeration is bound to fall behind --
// new events such as onpointerrawupdate keep being added, and missing one means missing every
// navigation target on that page.
func eventHandlerAttr(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if len(k) < 5 || !strings.HasPrefix(k, "on") {
		return false
	}
	for i := 2; i < len(k); i++ {
		if k[i] < 'a' || k[i] > 'z' {
			return false
		}
	}
	return true
}

// handlerPaths fishes in-site paths out of inline event handlers.
//
// Writings like onclick="location.href='/x'", onmouseover="window.open('/y')" are everywhere in
// enterprise applications: the page holds no a tag at all, navigation is entirely up to the script.
// It reuses the one regex used for mining inline scripts -- a handler body is JS to begin with, so
// the rules should be the same set.
//
// It reads only literal paths starting with /, at most 8 of them, and a value with no slash returns
// straight away (for the vast majority of on* attributes -- this.className='on',
// MM_swapImage(...) -- not a single regex runs) -- that is the entire behaviour from before the
// change, not one byte altered.
// The few kinds deliberately not read (review proved that each of them would click confirm on the
// user's behalf, or that not enough evidence can be obtained):
//   - the relative writing with no slash, location.href='delUser.do?id=3'
//   - the writing where the handler holds a full URL (https://host/p)
//   - the script body of the javascript: pseudo-protocol in href / action / formaction
//
// Inside them, the delete / disable / close kind of action that follows confirm('Really delete?')
// has wildly varying names (disable / closeAccount / delUser / rm_item), and IsDangerous with only a
// dozen or so English keywords cannot stop them.
// These read surfaces were added once and then withdrawn wholesale by the decision of the person
// responsible; do not reopen them.
func handlerPaths(val string) []string {
	if len(val) < 3 || !strings.Contains(val, "/") {
		return nil
	}
	var out []string
	for _, m := range jsPathRe.FindAllStringSubmatch(val, 8) {
		out = append(out, m[1])
	}
	return out
}

// noscriptDepthCap caps how many levels of nested noscript parsing are done.
const noscriptDepthCap = 2

// noscriptDoc re-parses the content of a noscript as HTML.
//
// In scripting-enabled mode x/net/html keeps the content of a noscript as plain text, and not one of
// the a or form elements inside it ever becomes a node -- which is what the browser does too.
// But what the scanner cares about is not how the browser renders it, it is whether the server
// recognises these URLs: a noscript usually holds a whole no-script fallback page set, and that is a
// parallel entry surface, often older and less often scanned by anyone.
//
// When the content is empty or holds no markup it returns nil and the caller can simply skip it --
// this is a best-effort place to begin with.
// The last two return values are parseDoc's flags (this stretch took the depth-limited fallback /
// the fallback tree was truncated by the node-count cap); the caller merges them into PageInfo, so a
// fallback triggered inside a sub-document does not thereby go invisible in the page-level counts.
func noscriptDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.Contains(raw, "<") {
		return nil, false, false
	}
	// when the parser errors out because the nesting is too deep, take the depth-limited fallback (see parsefallback.go) instead of dropping the whole stretch.
	return parseDoc([]byte(raw))
}

// commentBudget is how many comment stretches a single page may re-parse at most.
//
// Mining things out of comments is a small item on the ledger, and it must not be allowed to become
// a big one: some pages (especially old CMSes and ones generated by template engines) carry hundreds
// of comment stretches, and running each one through the HTML parser again costs more time than
// parsing the whole page. A few dozen is enough to cover the ones that really have something in them.
const commentBudget = 40

// maxCommentBytes is the length cap for a single comment stretch to take part in re-parsing.
//
// Stuffing a whole minified template into a comment is common practice, and a comment of several
// hundred KB is not worth parsing.
const maxCommentBytes = 64 << 10

// commentInterest decides whether a comment stretch holds markup worth parsing.
//
// The threshold must be cheap: the vast majority of comments are copyright headers, build
// information or section notes, with not a single tag inside them. Block them with two Contains
// calls first, and only then reach for the parser.
func commentInterest(raw string) bool {
	if len(raw) < 8 || len(raw) > maxCommentBytes {
		return false
	}
	if !strings.Contains(raw, "<") {
		return false
	}
	for _, k := range []string{"href", "src", "action", "data-"} {
		if strings.Contains(raw, k) {
			return true
		}
	}
	return false
}

// commentDoc re-parses one comment stretch as HTML.
//
// Commented-out markup is a very real kind of entry clue: an admin link temporarily switched off
// before going live, an older navigation, the script given to old IE inside a conditional comment --
// the URLs they point at are often still alive, while the page mentions them nowhere else.
// The HTML parser takes a comment as one whole stretch of text, and without re-parsing not one word
// of it is visible.
// The return values are the same as noscriptDoc's (document, took the fallback, truncated).
func commentDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	if !commentInterest(raw) {
		return nil, false, false
	}
	return parseDoc([]byte(raw))
}

// The group below runs in the opposite direction: of the URLs already read out, which ones should not
// enter the crawl queue.
//
// Stylesheets, icons, fonts, lazy-loaded images and pdf/zip come back as a pile of bytes nothing can
// be read out of, yet they take up request budget and browser render slots just as a page does, and
// they also register cache busters such as ?v=3 as injection points. Recognising them by tag and rel
// at the extraction layer is cheaper than waiting until they are fetched and looking at the
// Content-Type -- and it does not change the meaning of Pages(): these URLs are simply no longer
// taken in as pages.

// liveAssetSuffixes is the three entries in staticSuffixes that "are in fact worth fetching".
//
//	.js   comes back and is mined as text (MinePaths); it is through this path that module-preloaded chunks are read
//	.svg  can be generated dynamically, and on direct access the browser executes the script inside it, so it is a legitimate carrier for Reflected
//	.map  a source map holds unminified source, and the URLs mined out of it are more complete than those in the minified artifact
//
// The remaining suffixes (.css .png .woff2 .pdf .zip ...) are the dead resources.
var liveAssetSuffixes = []string{".js", ".svg", ".map"}

// cacheBusterNames is the query parameter names that are "pure cache busters" (lowercase, exact match).
//
// When a URL with a static suffix (.css/.png/.pdf ...) carries a query string, there are two
// completely different situations:
//
//	cache buster  /a.css?v=3, /app.css?ver=6.2, /x.png?t=1690000000 -- the server does not look at
//	              this parameter at all, what comes back is still the same static file, and all it does
//	              is register v as an injection point that never reflects. This is the one to save.
//	real parameter  /img/photo.jpg?w=100 (a thumbnail proxy), /files/report.pdf?dl=1,
//	              /css.php?theme=dark, 163's cms-bucket .jpg?imageView&thumbnail=240x240, a signed pdf
//	              download URL -- the path looks like a static file, but behind it is in fact a dynamic
//	              handler with parameters. It was fetched before the change (BEFORE) and its parameters
//	              tested too; dropping the whole class means less coverage, violating "no regressions".
//
// So only "every single parameter name in the query string is a cache buster" is dropped as a static
// resource; if any one of them is not a cache-buster name, it is taken in as before.
// Keep the list narrow rather than wide: one name too many = one more class of URL dropped that may
// have carried a real parameter; one name too few = one more static file request sent.
// The values and the names are pinned down by TestCacheBusterNamesArePinned; changing them means
// changing the test along with them.
var cacheBusterNames = map[string]bool{
	"v": true, "ver": true, "version": true, "rev": true, "revision": true, "build": true,
	"t": true, "ts": true, "time": true, "timestamp": true, "stamp": true, "mtime": true,
	"_": true, "cb": true, "cache": true, "cachebust": true, "cachebuster": true, "nocache": true,
	"bust": true, "hash": true, "r": true, "rnd": true, "random": true,
}

// stampTokenMaxLen is the maximum length of a "bare cache buster" (a parameter with no equals sign,
// such as ?tls2fv, ?1690000000, ?v2, ?1.2.3).
// Drupal's css_js_query_string and the old-style style.css?20240101 are both this shape: a short
// alphanumeric string with digits in it.
// Forty characters is enough to hold an md5/sha1 hex digest (32/40); anything longer is not a cache
// buster.
const stampTokenMaxLen = 40

// isStampToken decides whether a query parameter with no equals sign is a "bare cache buster": made
// up only of letters, digits, dots, hyphens and underscores, no longer than stampTokenMaxLen, and
// holding at least one digit.
// At least one digit is the key: letters-only parameters with no equals sign, such as ?imageView,
// ?download and ?raw, are genuine switches and are taken in as before; a short string with digits in
// it (tls2fv, v2, 20240101, a4feecea96fa) sitting after a static file can hardly be anything but a
// version stamp.
func isStampToken(s string) bool {
	if s == "" || len(s) > stampTokenMaxLen {
		return false
	}
	digit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '.', c == '-', c == '_':
		default:
			return false
		}
	}
	return digit
}

// isCacheBusterParam decides whether a query parameter (name, or the name part of name=value) is a
// pure cache buster.
// hasValue says this parameter carries an equals sign: one with no equals sign is recognised by
// isStampToken (a short string with digits in it), one with an equals sign by the list.
func isCacheBusterParam(name string, hasValue bool) bool {
	if strings.ContainsAny(name, "%+") {
		if dec, err := url.QueryUnescape(name); err == nil {
			name = dec
		}
	}
	name = strings.ToLower(name)
	if cacheBusterNames[name] {
		return true
	}
	return !hasValue && isStampToken(name)
}

// onlyCacheBusters decides whether every parameter in the query string (without the ?) is a pure
// cache buster. An empty query string counts too (there is no real parameter at all).
// Parameters are split on & and ;: the theme in the old-style ;-separated writing (?v=3;theme=x) must
// not be carried along by the v in front of it.
func onlyCacheBusters(q string) bool {
	for q != "" {
		var seg string
		if i := strings.IndexAny(q, "&;"); i >= 0 {
			seg, q = q[:i], q[i+1:]
		} else {
			seg, q = q, ""
		}
		if seg == "" {
			continue
		}
		name, hasValue := seg, false
		if i := strings.IndexByte(seg, '='); i >= 0 {
			name, hasValue = seg[:i], true
		}
		if !isCacheBusterParam(name, hasValue) {
			return false
		}
	}
	return true
}

// assetPathQuery splits a URL into (path part, query string); the query string holds neither the ?
// nor the fragment after the #.
func assetPathQuery(p string) (path, query string) {
	if i := strings.IndexByte(p, '#'); i >= 0 {
		p = p[:i]
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i], p[i+1:]
	}
	return p, ""
}

// inertAssetPath decides whether a path or URL is a static resource that "nothing can be read out of
// even once it has been fetched".
// The suffix list reuses hasStaticSuffix, so that the two places do not each maintain a copy.
//
// Only a static suffix with no query string (or with a query string that is all cache busters, see
// cacheBusterNames) counts; one carrying a real parameter (/img/photo.jpg?w=100,
// /files/report.pdf?dl=1) may have a dynamic handler behind it and does not count -- see above.
func inertAssetPath(p string) bool {
	if !hasStaticSuffix(p) {
		return false
	}
	path, query := assetPathQuery(p)
	low := strings.ToLower(path)
	for _, s := range liveAssetSuffixes {
		if strings.HasSuffix(low, s) {
			return false
		}
	}
	return onlyCacheBusters(query)
}

// inertLinkRels is the rel values in a <link> that say outright "this is a resource, not a page".
//
// dns-prefetch and preconnect were deliberately left out: their href is a host root URL rather than
// a resource file, and in a single-host scan the ones pointing at another host are stopped by the
// scope and cost not a single request; what is left are hosts inside the same wildcard range --
// measured on the sohu home page, its dns-prefetch list holds mp.sohu.com, which is a whole separate
// application. The requests saved can be ignored, while what is dropped may be a host.
var inertLinkRels = map[string]bool{
	"stylesheet": true, "icon": true,
	"apple-touch-icon": true, "apple-touch-icon-precomposed": true,
	"mask-icon": true,
}

// inertPreloadAs is the handful of as= values on preload/prefetch that point at media and style
// resources.
// as=fetch/script/document/worker, or no as written at all, is still followed as before: those are
// endpoints, scripts and pages.
var inertPreloadAs = map[string]bool{
	"image": true, "font": true, "style": true,
	"video": true, "audio": true, "track": true,
}

// inertLink decides whether a <link> points at a resource rather than a page. href is its raw value.
//
// rel is a space-separated multi-value ("shortcut icon", "alternate stylesheet"); it is split into
// words and judged one by one, case-insensitively. hreflang/canonical/alternate/amphtml/
// next/prev/manifest/search/shortlink/modulepreload are none of them in here, and are taken in as
// before.
//
// rel saying it is a resource is not enough; the URL itself also has to be a static file before it is
// dropped (a static suffix, and no real parameter in the query string):
// <link rel=stylesheet href="/css.php?theme=dark">, /StylesResources.axd?s=..., 163's combo style
// merge URL (/??a.css,b.css), the suffix-less /favicon -- the ones with no static suffix on the path
// are dynamic endpoints, they were fetched before the change and their parameters tested, and they
// must not be dropped as a whole class just because rel=stylesheet (9 of the real 24 pages had them:
// 4 ASP.NET StylesResources.axd, 2 JD.com combo merge URLs, 3 fonts.googleapis.com/css).
func inertLink(n *html.Node, href string) bool {
	rel, _ := attr(n, "rel")
	as, _ := attr(n, "as")
	as = strings.ToLower(strings.TrimSpace(as))
	relInert := false
	for _, tok := range strings.Fields(strings.ToLower(rel)) {
		if inertLinkRels[tok] {
			relInert = true
			break
		}
		if (tok == "preload" || tok == "prefetch") && inertPreloadAs[as] {
			relInert = true
			break
		}
	}
	if !relInert {
		return false
	}
	href = strings.TrimSpace(href)
	if !hasStaticSuffix(href) {
		return false
	}
	_, query := assetPathQuery(href)
	return onlyCacheBusters(query)
}

// mediaTag decides whether this tag is a media element.
// The data-* URLs sitting on them (data-src, data-original...) are lazy-loaded media files.
func mediaTag(tag string) bool {
	switch strings.ToLower(tag) {
	case "img", "source", "video", "audio", "track", "picture":
		return true
	}
	return false
}

// The group below governs the "name" in data-*-url (the name-suffix rule).
//
// The main gate is the allowlist (dataURLNameAllow): every word in the name has to be a recognised
// read-only/navigation word before it is taken in, and a name with a word we cannot recognise is
// skipped whole. The blocklists (destructiveNameWords / dataActionWords / routeVerbTokens ... below)
// are kept, demoted to a second gate -- a blocklist can never be listed to completion (the third
// round of review proved it with eight names such as data-poweroff-url, data-refund-url and
// data-rollback-url: before the change not one GET was sent, after the change all of them were), so
// it can only be a supplement, never the basis.
//
// The name-suffix rule opened up an arbitrary prefix, so whatever the name says has to be looked at
// carefully:
//
//	destructive words  config.IsDangerous looks only at the URL's value, and values like
//	                   data-logoff-url=/Account/LogOff, data-remove-url=/cart/lines/7 hold no keyword
//	                   at all -- the page itself states "log out / delete" in the attribute name, and
//	                   the crawler goes and GETs it anyway. In the baseline only neutral names
//	                   (data-url, data-href ...) were taken in; this is a new class of request opened
//	                   by the name-suffix rule, so one more gate on the name is a must.
//	resource words     data-image-url, data-avatar-url and data-cdn-url point at media and static
//	                   files, nothing can be read out of them once fetched, and they also eat each
//	                   page's slots in document order, squeezing out the data-search-url that comes
//	                   later.
//
// The name is split into words on - and _ and judged one by one; for writings split apart by a
// separator (log-out, sign_out) two adjacent words are joined back together and judged once more.
// Used only in the name-suffix rule: the exact allowlist (data-url, data-href ...) is itself a
// neutral name and is unaffected.
// The cost of blocking wrongly is only one fewer extra endpoint that "the baseline would not have
// requested anyway", while the cost of failing to block is going and GETting a destructive URL, so
// the word list is kept wide rather than narrow.

// destructiveNameWords is the destructive words that block on a whole-word match in the name
// (including the directly run-together logoff/signout).
// The ones that are short and easily form part of another word (drop/ban/kill/exit/reset/clear) are
// matched as whole words only: data-dropdown-url, data-banner-url and data-skill-url are all normal
// names.
var destructiveNameWords = map[string]bool{
	"logout": true, "logoff": true, "signout": true, "signoff": true,
	"delete": true, "remove": true, "destroy": true, "drop": true, "purge": true,
	"deactivate": true, "unsubscribe": true, "cancel": true, "revoke": true,
	"reset": true, "clear": true, "exit": true, "disable": true, "ban": true,
	"terminate": true, "uninstall": true, "unlink": true, "erase": true, "wipe": true, "kill": true,
	// wordings of the same kind that review probed out as missing: quit, discard, empty, unfollow, abort
	"quit": true, "trash": true, "empty": true, "unfollow": true, "discard": true, "abort": true,
}

// destructiveNameStems is the destructive stems that are long enough not to collide with a normal
// word; a word starting with one is blocked:
// it covers the inflections deleted/deleting/deletion, removed/removal, cancelled/cancellation,
// revocation, terminated/termination, disabled and erased/erasing.
var destructiveNameStems = []string{
	"logout", "logoff", "signout", "signoff", "delet", "remov", "destroy", "purg",
	"deactivat", "unsubscri", "cancel", "revok", "revoc", "terminat", "uninstall",
	"unlink", "eras", "wipe", "disabl",
}

// assetNameWords is the resource words that block on a whole-word match in the name; they all mean
// "what is kept here is a file".
// Whole-word match only (plus the form with the plural s removed), no stems: other words of this
// kind, data-logon-url and data-photography-url, should not be caught by mistake.
var assetNameWords = map[string]bool{
	"image": true, "img": true, "thumb": true, "thumbnail": true, "avatar": true,
	"poster": true, "logo": true, "icon": true, "favicon": true, "photo": true,
	"picture": true, "pic": true, "video": true, "audio": true, "font": true,
	"css": true, "style": true, "stylesheet": true, "background": true, "bg": true,
	"cdn": true, "sprite": true, "png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true,
}

// dataActionWords is the "one click and the state changes" wordings common in data-*-url beyond
// routeVerbTokens.
var dataActionWords = map[string]bool{
	"follow": true, "like": true, "unlike": true, "vote": true, "upvote": true, "downvote": true,
	"subscribe": true, "toggle": true, "share": true, "bookmark": true, "favorite": true,
	"favourite": true, "join": true, "leave": true, "block": true, "mute": true, "report": true,
}

// skippedNameWord decides whether one word in a name is a destructive word or a resource word.
func skippedNameWord(w string) bool {
	if w == "news" { // news is a noun, not the plural of new (routeVerbTokens holds new)
		return false
	}
	single := strings.TrimSuffix(w, "s") // plurals: bans, icons, images
	if destructiveNameWords[w] || destructiveNameWords[single] || assetNameWords[w] || assetNameWords[single] {
		return true
	}
	// state-changing verbs: the same table as the one value routing uses (routeVerbTokens, see crawlgate.go).
	// Admin back ends do exactly this -- they use attributes such as data-reboot-url, data-restore-url
	// and data-install-url to hold action endpoints, while config.IsDangerous recognises only a dozen
	// or so keywords and lets anything through whose value does not hold them -- the scanner only
	// reads and never writes, so a name that says "this is an action" by itself should not be GETted.
	if routeVerbTokens[w] || routeVerbTokens[single] || dataActionWords[w] || dataActionWords[single] {
		return true
	}
	for _, s := range destructiveNameStems {
		if strings.HasPrefix(w, s) {
			return true
		}
	}
	// these three stems are long enough and do not turn up inside a normal word, so they are blocked
	// even when run together directly after another word (userlogout, forcesignout).
	// The short words (drop, ban, kill, exit) must never be treated this way: dropdown, banner and
	// skill are all good words.
	for _, s := range destructiveNameInfixes {
		if strings.Contains(w, s) {
			return true
		}
	}
	return false
}

// destructiveNameInfixes is the long stems that are certainly a destructive wording wherever in a
// word they turn up.
var destructiveNameInfixes = []string{"logout", "logoff", "signout"}

// skippedDataName decides whether a data-* attribute name (with the data- prefix, lowercased or not)
// says by itself "this is a destructive operation" or "this is a resource file".
func skippedDataName(key string) bool {
	name := strings.TrimPrefix(strings.ToLower(key), "data-")
	toks := strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' })
	for i, t := range toks {
		if skippedNameWord(t) {
			return true
		}
		// log-out, sign_out, back-ground: writings split apart by a separator, joined back together and judged once more
		if i+1 < len(toks) && skippedNameWord(t+toks[i+1]) {
			return true
		}
	}
	return false
}

// dataURLNameAllow is the words allowed to turn up in a name-suffix source (data-*-url ...):
// read-only/navigation/content nouns and modifiers.
//
// Once the data- prefix and the URL-type suffix are stripped off the name, it is split into words on
// - and _, and every word has to be in here (or be a version-number word such as v1/v2) before the
// whole name is taken in; one unfamiliar word and the whole name is skipped. The standard for putting
// a word in: when this word turns up on its own in data-<word>-url, what it points at can hardly be
// anything but a "read a thing" endpoint (search, autosuggest, list, detail, paging, feed, config
// JSON, cart page ...) rather than a "do a thing" endpoint. Any noun/verb that is often enough an
// action endpoint is left out without exception: order/checkout/payment (placing and settling an
// order), post/comment/review in the singular (posting and commenting; only the plural lists go in),
// sort/store (sorting and saving/storing), reload/refresh (reloading config, refreshing a token),
// login/signin/register/session/token/account (authentication), log/track/beacon (telemetry
// reporting), share, upload/download/export/import, open/show/hide/toggle/close (interface
// switches), complete/new/action/do.
// Anything we are unsure about is left out -- putting too few in only means taking in one fewer extra
// endpoint that BEFORE would not have requested anyway, while putting too many in means going and
// GETting a URL with side effects.
//
// Sources: the read-only words review suggested (search, source, autocomplete, suggest, list,
// results, detail, view, load, fetch, more, items, filter) plus the words used by the names whose
// value is a path that were seen on real pages (a 24-page corpus): gov.uk's data-source-url and
// data-ga4-search-url; a certain retail site's data-cmp-config-cart-url and
// data-cmp-config-mini-cart-url; a portal's data-nlog-target-url, data-ie-url and
// data-band/blog/cafe/calendar/memo/facebook/twitter-url; a certain site's data-sdk-url.
// The names in the corpus whose value is not a path (data-carousel-tiles-reload-url=null,
// data-use-short-url=on, data-geodis-obfuscated-url=base64) cannot produce a link in the first place,
// so no word is added for them.
// Words with digits in them (ga4) are listed one by one; for version-number words such as v1/v2 see
// isVersionToken.
// Every word is lowercase and holds no separator; plural and singular are listed separately (no
// automatic s-stripping), and which form goes in is a deliberate choice.
// TestDataNameAllowlistIsClean checks mechanically: no word in the list is in any action/destructive/
// resource table, and none of them triggers config.IsDangerous.
var dataURLNameAllow = map[string]bool{
	// retrieval, autosuggest, paging, fetching data
	"search": true, "suggest": true, "suggestion": true, "suggestions": true, "autosuggest": true,
	"autocomplete": true, "typeahead": true, "lookup": true, "query": true, "find": true,
	"fetch": true, "load": true, "get": true, "more": true, "next": true, "prev": true, "previous": true,
	"page": true, "pages": true, "paging": true, "pagination": true, "filter": true, "filters": true,
	"facet": true, "facets": true, "infinite": true, "scroll": true, "lazy": true, "async": true, "preview": true,
	// lists, details, results
	"list": true, "lists": true, "results": true, "result": true, "detail": true, "details": true,
	"view": true, "item": true, "items": true, "entry": true, "entries": true, "quick": true,
	"advanced": true, "global": true, "site": true, "full": true,
	// content nouns
	"source": true, "sources": true, "src": true, "content": true, "contents": true, "data": true,
	"json": true, "html": true, "xml": true, "fragment": true, "partial": true, "template": true,
	"templates": true, "config": true, "configuration": true, "feed": true, "feeds": true, "stream": true,
	"news": true, "article": true, "articles": true, "posts": true, "story": true, "stories": true,
	"topic": true, "topics": true, "tags": true, "category": true, "categories": true,
	"product": true, "products": true, "catalog": true, "cart": true, "mini": true,
	"comments": true, "reviews": true, "related": true, "recommend": true, "recommended": true,
	"recommendation": true, "recommendations": true, "popular": true, "trending": true, "latest": true,
	"recent": true, "featured": true, "top": true, "history": true,
	// navigation, site structure
	"menu": true, "nav": true, "navigation": true, "breadcrumb": true, "breadcrumbs": true, "sitemap": true,
	"tree": true, "map": true, "stores": true, "location": true, "locations": true, "locator": true,
	"event": true, "events": true, "schedule": true, "calendar": true, "home": true, "main": true,
	"help": true, "info": true, "about": true, "faq": true, "widget": true, "module": true,
	"component": true, "header": true, "footer": true, "sidebar": true,
	// service/component/namespace words seen on real pages (a portal's service entries and social
	// entries, Adobe core component cmp, GA4, a portal's click-log nlog and ie, a third-party sdk
	// loader page). All nouns; the name cannot carry an action out of them.
	"blog": true, "cafe": true, "band": true, "memo": true, "facebook": true, "twitter": true,
	"cmp": true, "ga": true, "ga4": true, "nlog": true, "ie": true, "sdk": true,
	// modifiers describing the endpoint's shape (the words themselves carry no action meaning)
	"ajax": true, "xhr": true, "remote": true, "rest": true, "service": true, "services": true,
	"api": true, "endpoint": true, "url": true, "uri": true, "href": true, "link": true, "links": true,
	"target": true, "base": true, "root": true, "public": true, "default": true, "common": true,
	"primary": true, "secondary": true,
}

// isVersionToken recognises endpoint version-number words such as v1, v2 and v10: v plus one to three
// digits.
func isVersionToken(t string) bool {
	if len(t) < 2 || len(t) > 4 || t[0] != 'v' {
		return false
	}
	for i := 1; i < len(t); i++ {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return true
}

// readOnlyDataName decides whether every word in a name (with the data- prefix and the URL-type
// suffix already stripped off) is in the allowlist.
// It splits into words on - and _, scanning by hand and allocating nothing; empty words (consecutive
// separators) are ignored; having no words at all counts as passing -- there is no wording in the
// name to take issue with, and the value still has to pass config.IsDangerous and every later gate
// just the same.
func readOnlyDataName(stem string) bool {
	start := 0
	for i := 0; i <= len(stem); i++ {
		if i < len(stem) && stem[i] != '-' && stem[i] != '_' {
			continue
		}
		if i > start {
			if tok := stem[start:i]; !dataURLNameAllow[tok] && !isVersionToken(tok) {
				return false
			}
		}
		start = i + 1
	}
	return true
}

const (
	// maxRawTextDocs is how many stretches of "markup inside raw text" -- noframes / noembed /
	// iframe fallback content / iframe srcdoc -- a single page may re-parse at most;
	// maxRawTextDocBytes is the length cap for each stretch.
	// Like comments it is a small item on the ledger (commentBudget takes 40, this one is smaller:
	// these constructs are rare to begin with), and it must not be allowed to become a big one.
	maxRawTextDocs     = 8
	maxRawTextDocBytes = 64 << 10
)

// rawTextDoc re-parses the text of noframes / noembed / iframe fallback content / iframe srcdoc as
// HTML.
//
// The first three are the same matter as noscript: the parser keeps the content as plain text and not
// one of the a / form elements inside it ever becomes a node, and the whole frameless navigation of
// an old-style frameset site hides inside noframes. srcdoc is a complete embedded document held in an
// attribute.
// Two cheap checks, the length and '<', block the vast majority first (fallback content is usually one
// plain sentence, "Your browser does not support iframes"), and only then is the parser reached for;
// the nesting depth is capped by noscriptDepthCap at the call site.
func rawTextDoc(raw string) (doc *html.Node, fallback, truncated bool) {
	if len(raw) > maxRawTextDocBytes {
		return nil, false, false
	}
	return noscriptDoc(raw)
}
