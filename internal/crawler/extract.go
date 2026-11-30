package crawler

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Form is one form parsed out of a page.
type Form struct {
	Method  string
	Action  string
	Enctype string
	// Fields keeps each field's original default value.
	// This matters a great deal: many back ends validate that the fields are legal, and submitting
	// after clearing the original values is often rejected outright,
	// with the result that no reflection is obtained at all and the vulnerability is missed.
	Fields map[string]string
	Order  []string // field order, so scan results are reproducible

	// Counts of the submit controls, used only by formIsDestructive: how many clickable submit buttons
	// there are in all, and how many of those are not destructive.
	// A button's name does not necessarily reach Fields (the name of a destructive button is not merged
	// into the default fields), so looking at the fields alone does not show it.
	submitTotal  int
	submitBenign int

	// deadDestructive records "this form carries destructive intent in its text, but the thing carrying
	// it is not a clickable submit control".
	//
	// Why it is needed: submitTotal only counts "clickable submit buttons", whereas
	//   - a button carrying disabled is not counted (the bulk-delete button is greyed out until rows are
	//     selected, which is the most standard way of writing it);
	//   - <button type=button> / <input type=button|reset> return straight away in control (a single-page
	//     application submits by itself with JS);
	//   - some forms have no button at all and are submitted by a handler on an <a> or a div.
	// So submitTotal is permanently 0 for these three kinds of form, and formIsDestructive's second
	// condition (submitTotal > 0 && submitBenign == 0) never holds -- a "bulk delete" form is therefore
	// registered as a benign form, the probe stage really does send a POST to it, and the body carries
	// the form's own valid CSRF token.
	// Measured 2026-10-09: all four shapes slipped through (the audit is in formguard_deadbtn_test.go).
	deadDestructive bool
}

// PageInfo is all the usable information extracted from one page.
type PageInfo struct {
	Links   []string
	Forms   []*Form
	Scripts ScriptRefs

	// DroppedForms is the number of forms that were not registered because submitting them with their
	// default values is itself a destructive action (see formIsDestructive).
	// It is only a count, for the coverage report / diagnostics; these forms do not reach Forms, and no
	// formaction variant is derived from them either.
	DroppedForms int

	// ParsedFallback says this page was read with the depth-limited fallback tree after html.Parse
	// errored out (more than 512 nested elements), see parsefallback.go; FallbackTruncated says the
	// fallback tree hit the node cap and the bytes after it were not read.
	// Only flags for counting, so the coverage report / diagnostics can see "how many pages took the
	// fallback"; they do not affect the crawl.
	ParsedFallback    bool
	FallbackTruncated bool
}

// Fishes paths out of inline scripts. An SPA's API URLs usually appear only in JS, and not crawling
// them loses the whole block.
// Deliberately kept very tight: it must start with a single slash, contain no space and no quote, and
// its length is limited.
var jsPathRe = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./]{1,160}(?:\?[A-Za-z0-9_\-.=&%]{0,120})?)["']`)

// attr reads a node attribute; the attribute name is case-insensitive.
func attr(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

// textOf returns the plain-text content of a node.
func textOf(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

// resolve resolves an href that may be a relative path into an absolute URL.
func resolve(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	// Before parsing, a browser deletes every Tab / newline / carriage return in a URL (it does not
	// replace them with spaces); Go's url.Parse errors out on them outright and the whole link is lost.
	// They have to be deleted before the protocol is recognised below: "java<newline>script:" becomes
	// javascript: once they are gone, and is blocked just the same.
	if href = stripURLWhitespace(href); href == "" {
		return ""
	}
	low := strings.ToLower(href)
	// Every non-HTTP protocol is discarded; javascript: and data: in particular must never be "visited"
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "file:"} {
		if strings.HasPrefix(low, p) {
			return ""
		}
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(u)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	return normalizeURL(abs.String())
}

// defaultValueFor fills an empty field with a value that fits its type, to get the request past the
// back end's validation where possible.
func defaultValueFor(inputType, name string) string {
	t := strings.ToLower(inputType)
	n := strings.ToLower(name)
	switch t {
	case "email":
		return "scanner@example.com"
	case "url":
		return "https://example.com/"
	case "number", "range":
		return "1"
	case "tel":
		return "13800000000"
	case "date":
		return "2024-01-01"
	case "datetime-local":
		return "2024-01-01T00:00"
	case "time":
		return "12:00"
	case "month":
		return "2024-01"
	case "week":
		return "2024-W01"
	case "color":
		return "#336699"
	case "checkbox", "radio":
		return "on"
	case "password":
		return "Scanner#2024"
	}
	switch {
	case strings.Contains(n, "email"):
		return "scanner@example.com"
	case strings.Contains(n, "phone") || strings.Contains(n, "mobile"):
		return "13800000000"
	case strings.Contains(n, "url") || strings.Contains(n, "link"):
		return "https://example.com/"
	case strings.Contains(n, "age") || strings.Contains(n, "count") || strings.Contains(n, "num"):
		return "1"
	}
	return "rscan"
}

// add records one form field, keeping the order of first appearance.
func (f *Form) add(name, val string) {
	if _, dup := f.Fields[name]; !dup {
		f.Order = append(f.Order, name)
	}
	f.Fields[name] = val
}

// optionValue takes the value one option would submit: the value attribute if it is non-empty,
// otherwise the option's text (whitespace trimmed), and an empty string if there is neither.
// This is firstOption's rule from before the change, word for word -- including taking the text of a
// placeholder item with value="" ("Please select a country").
func optionValue(x *html.Node) string {
	if v, ok := attr(x, "value"); ok && v != "" {
		return v
	}
	return strings.TrimSpace(textOf(x))
}

// selectDefault takes a dropdown's default value.
//
// When no option carries selected, it is exactly as it was before the change: the first option with
// content (a placeholder item counts too, it is not skipped).
// Not skipping the placeholder item is deliberate: a delete option often sits right after it
// (bulk_action's "Please select / Delete / Archive"), and skipping it would make the default of a
// dropdown with no action field name become delete, which the destructive-form verdict cannot stop
// because it only looks at the action field name.
//
// Only an option carrying selected changes the default value (a browser really does submit it, and a
// back end that validates the dropdown lets the request through because of it), but there are two
// exceptions, both of which fall back to the first option:
// its value attribute is written out as an empty string (what the browser submits is an empty value,
// which the probe cannot use), or its value / text is a destructive word (selected must never turn the
// default value into a delete).
func selectDefault(sel *html.Node) string {
	first, picked := "", ""
	var walk func(*html.Node) bool
	walk = func(x *html.Node) bool {
		if x.Type == html.ElementNode && strings.EqualFold(x.Data, "option") {
			v := optionValue(x)
			if v != "" {
				if first == "" {
					first = v
				}
				if _, isSel := attr(x, "selected"); isSel && picked == "" {
					if raw, has := attr(x, "value"); (!has || raw != "") && !destructiveText(v) && !destructiveText(textOf(x)) {
						picked = v
					}
				}
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(sel)
	switch {
	case picked != "":
		return picked
	case first != "":
		return first
	}
	return "rscan"
}

// formBuilder merges the controls into a Form one by one.
type formBuilder struct {
	f      *Form
	chosen map[string]bool // radio / checkbox group: name -> whether the value already chosen is the one carrying checked
	extra  bool            // currently merging the "top up" controls (form= / the parser pointer): only missing names are topped up, and maxFieldsPerForm applies
	// pointer means the controls being merged were handed over by the parser's form pointer. Their
	// submit buttons are counted separately (ptrTotal / ptrBenign) and folded into the Form by the rule
	// below once the merging is done:
	// when the form already has submit buttons of its own (a descendant / form=), only its own are
	// counted and a benign button landing somewhere else cannot rescue it -- a form whose only submit is
	// Delete should not become probeable because of a Search button in some later div (a destructive
	// button outside does not change the verdict: when the form already has a submit of its own, total
	// is greater than 0 anyway).
	// When the form has no submit of its own at all (a table layout, with every button handed over by
	// the pointer), these buttons are its buttons and are counted as usual.
	pointer             bool
	ptrTotal, ptrBenign int
}

// full decides whether a topped-up control should be skipped: the name is already there, or the field
// count has reached the cap.
func (b *formBuilder) full(name string) bool {
	if !b.extra {
		return false
	}
	_, has := b.f.Fields[name]
	return has || len(b.f.Fields) >= maxFieldsPerForm
}

// set records one field.
func (b *formBuilder) set(name, val string) {
	if b.full(name) {
		return
	}
	b.f.add(name, val)
}

// choice records one radio / checkbox. A browser only submits the selected one; we still register the
// whole group's name as a field (so they do not disappear from probing).
// The default value: if any carry checked, the first checked one is taken; if none carries checked it is
// as it was before the change, a later one of the same name overwriting the earlier one (the last one in
// the group is taken) --
// "which one is the default when nobody is selected" is left alone, otherwise the default of a group
// like [delete, keep] would flip from keep to delete.
// One that carries checked but whose value is a destructive word does not count as selected (as in
// selectDefault, an explicit marker must never turn the default value into a delete) and is handled as
// not selected.
func (b *formBuilder) choice(x *html.Node, name, val string) {
	_, checked := attr(x, "checked")
	if checked && destructiveText(val) {
		checked = false
	}
	if done := b.chosen[name]; done {
		return
	}
	if b.full(name) {
		return
	}
	if b.chosen == nil {
		b.chosen = map[string]bool{}
	}
	b.chosen[name] = checked
	b.f.add(name, val)
}

// submit records one submit control. A browser only carries the one button that was clicked, so:
//   - the name and the value of a destructive button (Delete / 删除 / Sign out ...) are not merged into
//     the default fields -- a form that used to have the two named buttons Save + Delete took the last
//     field of the same name, and what went out was delete;
//   - every other button has its name registered as before (the name itself is a parameter the server
//     reads), and on a name clash the first one wins;
//   - only a clickable button (no disabled) counts towards submitTotal / submitBenign.
func (b *formBuilder) submit(x *html.Node, name string) {
	bad := destructiveText(submitLabel(x, name))
	if _, disabled := attr(x, "disabled"); !disabled {
		total, benign := &b.f.submitTotal, &b.f.submitBenign
		if b.pointer {
			total, benign = &b.ptrTotal, &b.ptrBenign
		}
		*total++
		if !bad {
			*benign++
		}
	} else if bad {
		// A greyed-out delete button: not counted towards submitTotal (it cannot be clicked), but it says
		// what this form is for.
		// Without recording it, "the button is greyed out until rows are selected" -- the most standard
		// way of writing bulk delete -- would be treated as a benign form.
		b.f.deadDestructive = true
	}
	if name == "" || bad {
		return
	}
	if _, has := b.f.Fields[name]; has {
		return
	}
	val, _ := attr(x, "value")
	if val == "" {
		if strings.EqualFold(x.Data, "button") {
			val = "rscan"
		} else {
			t, _ := attr(x, "type")
			val = defaultValueFor(t, name)
		}
	}
	b.set(name, val)
}

// control merges one input / textarea / select / button into the form.
func (b *formBuilder) control(x *html.Node) {
	name, _ := attr(x, "name")
	switch strings.ToLower(x.Data) {
	case "input":
		t, _ := attr(x, "type")
		kind := strings.ToLower(strings.TrimSpace(t))
		switch kind {
		case "button", "reset":
			// These two do not submit, so the name is not a parameter the server reads.
			// But the text still says what this form is for: <input type=button value="Delete selected">
			// together with JS submitting by itself is a common way of writing bulk delete in a
			// single-page application.
			if destructiveText(submitLabel(x, name)) {
				b.f.deadDestructive = true
			}
			return
		case "submit", "image":
			b.submit(x, name)
			return
		case "file":
			// no injection on a file-upload field: the semantics differ and it easily dirties business data
			return
		}
		if name == "" {
			return
		}
		val, _ := attr(x, "value")
		if val == "" {
			val = defaultValueFor(t, name)
		}
		if kind == "checkbox" || kind == "radio" {
			b.choice(x, name, val)
		} else {
			b.set(name, val)
		}
	case "textarea":
		if name != "" {
			val := textOf(x)
			if strings.TrimSpace(val) == "" {
				val = "rscan"
			}
			b.set(name, val)
		}
	case "select":
		if name != "" {
			b.set(name, selectDefault(x))
		}
	case "button":
		t, _ := attr(x, "type")
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "button", "reset":
			// Same as above: <button type=button>Delete selected</button> + JS submitting is the most
			// common shape in a single-page application.
			if destructiveText(submitLabel(x, name)) {
				b.f.deadDestructive = true
			}
			return
		}
		b.submit(x, name)
	}
}

// parseForm parses one form node into a Form.
//
// docURL is the page's own URL (the response URL, before <base href> rewrites it): by the spec an empty
// action submits to the document's own URL, not to where <base> points. Only a non-empty action is
// resolved relative to base.
// own is the whole page's control-ownership index (it may be nil), used to exclude descendant controls
// that "were assigned to another form via form=", and to top up the controls written outside the form
// but belonging to it, see formown.go.
func parseForm(docURL, base *url.URL, n *html.Node, own *formOwn) *Form {
	f := &Form{Method: "GET", Fields: map[string]string{}}
	if v, ok := attr(n, "method"); ok && strings.EqualFold(strings.TrimSpace(v), "post") {
		f.Method = "POST"
	}
	action, _ := attr(n, "action")
	f.Action = resolve(base, action)
	if f.Action == "" {
		// an empty action means submit to the current page
		f.Action = normalizeURL(docURL.String())
	}
	if v, ok := attr(n, "enctype"); ok {
		f.Enctype = strings.ToLower(strings.TrimSpace(v))
	}

	b := &formBuilder{f: f}
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.ElementNode && isControlTag(strings.ToLower(x.Data)) && !own.foreign(x, n) {
			b.control(x)
		}
		// A form with no submit control at all can only be submitted by JS, and then "what it is for" is
		// written only on something that looks clickable
		// (<a class=btn-danger>Delete selected</a>, <div role=button>清空</div>).
		// Only the evidence is collected here; whether to discard the form because of it is
		// formIsDestructive's call (and it only counts when submitTotal == 0), so the behaviour of a form
		// that does carry a clickable submit button does not change by a single word.
		if x.Type == html.ElementNode && !f.deadDestructive && destructiveText(deadClickLabel(x)) {
			f.deadDestructive = true
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)

	// Controls written outside the form but belonging to it: those pointed over by form=ID, and those
	// handed over by the parser's form pointer (a table layout). They only top up, they do not change an
	// existing field.
	b.extra = true
	for _, x := range own.attached(n) {
		b.control(x)
	}
	b.pointer = true
	for _, x := range own.pointerControls(n) {
		b.control(x)
	}
	if f.submitTotal == 0 {
		f.submitTotal, f.submitBenign = b.ptrTotal, b.ptrBenign
	}
	return f
}

// Extract parses one page and extracts the links that can be crawled on and all of the forms.
func Extract(base *url.URL, body []byte) *PageInfo {
	// html.Parse errors out on "more than 512 nested open elements" and gives up on the whole page; this
	// used to return an empty result -- the whole page's links / forms / scripts silently went to zero.
	// Changed to fall back to the depth-limited fallback tree (parsefallback.go) and read it anyway; a
	// page that parses normally does not take the fallback, and the behaviour does not change by a single
	// byte.
	doc, fallback, truncated := parseDoc(body)
	info := &PageInfo{ParsedFallback: fallback, FallbackTruncated: truncated}
	// A sub-document reparsed out of noscript / a comment / noframes / iframe fallback content / srcdoc
	// can also trigger the fallback or be truncated, so the flags are merged into the page-level result
	// (they only go up, never down); otherwise these pages are invisible in the "took the fallback" count.
	noteFallback := func(fb, tr bool) {
		info.ParsedFallback = info.ParsedFallback || fb
		info.FallbackTruncated = info.FallbackTruncated || tr
	}
	// A form with an empty action submits to the page itself, not to where <base> points: record the page
	// URL before <base href> rewrites base.
	docURL := base
	seen := map[string]bool{}
	// accept resolves a raw value into an absolute URL and returns an empty string for the ones we do not
	// want (parse failed, already have it, a static asset).
	accept := func(raw string) string {
		// An unrendered template placeholder ({{id}}, ${link}, undefined ...) is not a URL, see
		// looksPlaceholder.
		// It is blocked only here and does not go into the shared resolve: the rule for a form action and
		// a script src is left alone.
		if looksPlaceholder(raw) {
			return ""
		}
		abs := resolve(base, raw)
		if abs == "" || seen[abs] {
			return ""
		}
		// A static asset such as a stylesheet, an icon, a font, an image or a pdf/zip is not a page:
		// fetching it brings back nothing readable, and it would also register a cache buster like ?v=3
		// as an injection point.
		// Blocking them all in one place here means the a / iframe / inline-script / data-* sources do
		// not each have to block their own.
		// Only those with "a static suffix and no real parameter" are blocked: one with a real parameter
		// (/img/photo.jpg?w=100, /files/report.pdf?dl=1) may have a dynamic handler behind it, it was
		// fetched before the change and its parameters were tested too, so it must not be lost, see
		// inertAssetPath.
		if inertAssetPath(abs) {
			return ""
		}
		return abs
	}
	addLink := func(raw string) {
		if abs := accept(raw); abs != "" {
			seen[abs] = true
			info.Links = append(info.Links, abs)
		}
	}
	// The data-* URLs recognised by their name suffix (data-source-url and the like) are gathered first
	// and booked in together once the whole page has been walked -- see dataURLExtraCap.
	var extraData []string
	// Custom URL attributes without the data- prefix (requesturl, _src ...) are gathered separately and
	// come after the data-* ones when they are booked in, sharing the same slots, dataURLExtraCap: the
	// data-* candidates take slots by the old rule first and the custom attributes only top up what is
	// left -- so there is no new per-page cap, and a custom attribute coming earlier in the document
	// cannot squeeze out a data-* URL that used to be booked in.
	var extraCustom []string
	// How many of the page's "markup inside raw text" blocks -- noframes / noembed / iframe fallback
	// content / srcdoc -- are reparsed at most, see maxRawTextDocs.
	rawDocs := 0

	// <base href> changes the resolution base for every relative link on the page, so it has to be
	// scanned for in one pass before the body is walked.
	//
	// Missing it does not cost a few links, it puts every relative link on the page at the wrong place --
	// which is worse than not crawling at all, because the URLs it works out look perfectly respectable
	// while actually pointing at pages that do not exist.
	if b := findBase(doc); b != "" {
		if abs, err := base.Parse(b); err == nil {
			base = abs
		}
	}

	var own *formOwn
	// depth is used only to limit the nested reparsing of noscript and comments; ordinary DOM recursion
	// is not bound by it.
	comments := 0
	var walk func(n *html.Node, depth int)
	walk = func(n *html.Node, depth int) {
		// Commented-out markup. An admin link temporarily switched off before going live, an old
		// navigation, a script for old IE inside a conditional comment -- the URLs they point at are
		// often still alive, while nowhere else on the page mentions them a second time. The parser
		// takes a whole comment as text, and without reparsing not one word of it is visible.
		if n.Type == html.CommentNode && depth < noscriptDepthCap && comments < commentBudget {
			if doc, fb, tr := commentDoc(n.Data); doc != nil {
				comments++
				noteFallback(fb, tr)
				walk(doc, depth+1)
			}
		}
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "a", "area":
				if v, ok := attr(n, "href"); ok {
					addLink(v)
				}
			case "iframe", "frame":
				if v, ok := attr(n, "src"); ok {
					addLink(v)
				}
				// The links / forms inside an iframe's fallback content and its srcdoc (a whole embedded
				// HTML document), see rawTextDoc.
				if strings.EqualFold(n.Data, "iframe") && depth < noscriptDepthCap {
					if sd, ok := attr(n, "srcdoc"); ok && rawDocs < maxRawTextDocs {
						if doc, fb, tr := rawTextDoc(sd); doc != nil {
							rawDocs++
							noteFallback(fb, tr)
							walk(doc, depth+1)
						}
					}
					if rawDocs < maxRawTextDocs {
						if doc, fb, tr := rawTextDoc(textOf(n)); doc != nil {
							rawDocs++
							noteFallback(fb, tr)
							walk(doc, depth+1)
						}
					}
				}
			case "noframes", "noembed":
				// Same as noscript: the parser keeps the content as plain text, and the links inside it
				// only become visible on reparsing.
				if depth < noscriptDepthCap && rawDocs < maxRawTextDocs {
					if doc, fb, tr := rawTextDoc(textOf(n)); doc != nil {
						rawDocs++
						noteFallback(fb, tr)
						walk(doc, depth+1)
					}
				}
			case "link":
				// <link> is a whole surface that was being missed. The most valuable part is hreflang:
				// measured on one retail site's home page there were 85 of them, pointing at more than
				// forty regional subdomains (ae/ar/au/eu/tn/ma/il...), each one a complete application.
				// Regional sites are often on inconsistent versions, and being one patch behind is an
				// opportunity.
				// canonical and next/prev are just as worth following.
				// But a rel such as stylesheet/icon/font-preload points at a resource rather than a page,
				// and it is only not followed when the URL really is a static file (a static suffix, no
				// real parameter), see inertLink;
				// a dynamic stylesheet endpoint (css.php?theme=), hreflang/canonical/next/amphtml/manifest
				// and the rest are all as before.
				if v, ok := attr(n, "href"); ok && !inertLink(n, v) {
					addLink(v)
				}
			case "object":
				if v, ok := attr(n, "data"); ok {
					addLink(v)
				}
			case "embed":
				if v, ok := attr(n, "src"); ok {
					addLink(v)
				}
			case "meta":
				// <meta http-equiv=refresh content="0;url=..."> is a redirect target, and a redirect done
				// by the front end is not visible in the server log, so if the crawler does not follow it
				// the whole path is cut off.
				if eq, ok := attr(n, "http-equiv"); ok && strings.EqualFold(eq, "refresh") {
					if c, ok := attr(n, "content"); ok {
						if u := refreshURL(c); u != "" {
							addLink(u)
						}
					}
				}
			case "form":
				if own == nil {
					own = newFormOwn(doc, body) // built only when the page has a form; a page with no form does not pay for this pass
				}
				extractForm(info, docURL, base, n, own)
			case "noscript":
				// noscript's content has been parsed as plain text, and the links inside it only become
				// visible on reparsing.
				if depth >= noscriptDepthCap {
					break
				}
				if doc, fb, tr := noscriptDoc(textOf(n)); doc != nil {
					noteFallback(fb, tr)
					walk(doc, depth+1)
				}
			case "script":
				if src, ok := attr(n, "src"); ok {
					if abs := resolve(base, src); abs != "" {
						info.Scripts.External = append(info.Scripts.External, abs)
					}
					break
				}
				// An inline script: fish the API URLs out of it, and also keep it to mine parameter names
				// from in a moment.
				// An SPA's APIs and parameters often exist only in JS, and not fishing them out here loses
				// the whole block.
				body := textOf(n)
				if strings.TrimSpace(body) != "" {
					info.Scripts.Inline = append(info.Scripts.Inline, body)
				}
				for _, m := range jsPathRe.FindAllStringSubmatch(body, 200) {
					addLink(m[1])
				}
			}
			// URLs inside data-*. Front-end-driven navigation commonly writes the target here, only a
			// click jumps, and the page has no a tag at all -- measured on one research site's and one
			// retail site's home pages, each had fifteen or sixteen of them.
			//
			// Those nine old names (data-url, data-href, data-src ...) are still taken, whatever tag they
			// sit on: data-src on an img/video is mostly a static image and is blocked by the static-suffix
			// filter inside addLink;
			// but a dynamic one (a thumbnail proxy, photo.php?id=) is a real endpoint with parameters, it
			// was fetched before the change and its parameters were tested too, so the whole class must not
			// be dropped just because "it is on an img" -- that would be coverage getting smaller.
			//
			// The newly added "name suffix" source (data-*-url) did not exist before the change, which is
			// why it alone excludes media tags: there, the likes of data-image-url are basically resources,
			// and taking them in would only eat into the slots.
			media := mediaTag(n.Data)
			for _, a := range n.Attr {
				if dataURLAttr(a.Key) && looksLikePath(a.Val) {
					addLink(a.Val)
				} else if !media && len(extraData) < dataURLExtraScanCap && dataURLExtraAttr(a.Key) && looksLikePath(a.Val) {
					extraData = append(extraData, a.Val)
				} else if !media && len(extraCustom) < dataURLExtraScanCap && customURLAttr(a.Key) && looksLikePath(a.Val) && !hasStaticSuffix(a.Val) && !customValueHasVerb(a.Val) {
					// A custom URL attribute without the data- prefix: requesturl on the ad slots of one
					// portal's home page, _src on a lazily loaded iframe.
					// One whose value is a static file (that portal's 58 _url=....js data sources) is not
					// wanted, and media tags are excluded just as in the data-* tier.
					extraCustom = append(extraCustom, a.Val)
				}
				// Redirect targets inside an inline event handler. With front-end-driven navigation there
				// is often not a single a tag on the whole page, and the URL is written only in onclick.
				if eventHandlerAttr(a.Key) {
					for _, p := range handlerPaths(a.Val) {
						addLink(p)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, depth)
		}
	}
	walk(doc, 0)

	// The data-* URLs recognised by their name suffix are booked in last, and only the genuinely new ones
	// are taken: an endpoint already present elsewhere on the page (even with different parameter values)
	// takes no slot, and it stops once the slots are used up.
	// Deduplicating by endpoint signature follows the same rule as collect -- one more instance of the
	// same endpoint is not a new entry point.
	// The custom attributes (extraCustom) come after the data-* ones and share the same slots.
	var sigs map[string]bool // built only when the first genuinely new candidate appears; a page where telemetry copies are the majority never needs it
	added := 0
	for _, list := range [][]string{extraData, extraCustom} {
		for _, raw := range list {
			if added >= dataURLExtraCap {
				break
			}
			abs := accept(raw)
			if abs == "" {
				continue
			}
			if sigs == nil {
				// only the first dataURLExtraDedupeLinks links are used to work out signatures, so the cost
				// on a huge page has a ceiling.
				window := info.Links
				if len(window) > dataURLExtraDedupeLinks {
					window = window[:dataURLExtraDedupeLinks]
				}
				sigs = make(map[string]bool, len(window)+dataURLExtraCap)
				for _, l := range window {
					sigs[linkSignature(l)] = true
				}
			}
			if sig := linkSignature(abs); !sigs[sig] {
				sigs[sig] = true
				seen[abs] = true
				info.Links = append(info.Links, abs)
				added++
			}
		}
	}
	return info
}

// findBase takes out <base href>, and returns an empty string if there is none.
func findBase(doc *html.Node) string {
	var found string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if found != "" {
			return
		}
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "base") {
			if v, ok := attr(n, "href"); ok && strings.TrimSpace(v) != "" {
				found = v
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return found
}

// refreshRe takes the URL out of a meta refresh's content.
var refreshRe = regexp.MustCompile(`(?i)url\s*=\s*['"]?([^'";]+)`)

// refreshURL parses the redirect target of <meta http-equiv=refresh>.
func refreshURL(content string) string {
	m := refreshRe.FindStringSubmatch(content)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// dataURLAttr decides whether this data-* attribute name looks like one that holds a URL.
//
// Only a few explicit names are recognised, not every data-* is taken -- the likes of data-id and
// data-index are everywhere on a page, and taking them all in would flood the crawl queue with rubbish.
func dataURLAttr(key string) bool {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "data-") {
		return false
	}
	switch strings.TrimPrefix(k, "data-") {
	case "href", "url", "src", "link", "target-url", "action", "endpoint", "path", "route":
		return true
	}
	return false
}

// dataURLExtraNames is the name-suffix whitelist: the shape data-<anything>-url.
//
// On real pages the data-* attributes that hold a URL go far beyond dataURLAttr's nine:
// gov.uk's data-source-url=/api/search/autocomplete.json and
// data-ga4-search-url=/search/all, one retail site's data-cmp-config-cart-url,
// all of them the application's own APIs, mentioned nowhere else on the page.
// Only names "ending in -url/-uri/-endpoint/-api/-href" are recognised (a bare data-uri or
// data-api counts too), with no substring matching -- a run-together name like
// data-userinfourl or data-lightboxsrc is of unclear form and is not taken.
// The name part before the suffix also has to pass an allow-list: every word has to be a recognised
// read-only/navigation word for it to be taken (see dataURLExtraAttr and dataURLNameAllow), and an
// unrecognised word (data-poweroff-url, data-refund-url ...) makes the whole thing skipped -- this
// source is a class of request that did not exist before the change, and with a name we do not know it
// is better not to send it.
// Framework attributes (hx-get, ng-href, the likes of data-xxx-url-value) and {placeholder} templates
// are not covered by this rule, and the latter are blocked by looksLikePath as well.
var dataURLExtraNames = []string{"url", "uri", "endpoint", "api", "href"}

// dataURLExtraCap is how many data-* URLs recognised by their name suffix may be added at most within a
// single page.
//
// Measured on the portal's home page: there were 116 data-nlog-target-url and 40 data-ie-url,
// almost all of them telemetry copies of an <a href>, and after deduplication not one was left -- but
// not every page can be counted on to be that "kind", so one more hard cap is added. 8 was chosen:
// on real pages there are only 1-3 useful endpoints of this kind per page, 8 leaves plenty of room,
// and it still does not let a single page blow the crawl queue open.
// Only the "genuinely new" ones are counted; a URL already present elsewhere on the page takes no slot.
const dataURLExtraCap = 8

// dataURLExtraScanCap is how many candidates are kept at most while they are being gathered.
//
// It is only there to protect memory: most of the candidates will be discarded for duplicating
// something elsewhere, so it is much wider than the booking-in slots
// (the portal's 156 telemetry attributes fit too), but it must never grow without limit along with the
// page size.
const dataURLExtraScanCap = 256

// dataURLExtraDedupeLinks is how many of the page's leading links are compared against at most when
// deduplicating by endpoint signature.
//
// An endpoint signature parses the URL twice and then sorts the parameter names once, so if it were
// worked out for every single link, then on a page with a hundred-odd thousand links Extract's peak
// allocation would double as soon as one genuinely new candidate turned up (measured on 120,000 <a>:
// 134 MB -> 248 MB).
// A telemetry copy sits right next to its own <a>, and genuine navigation links rarely exceed a few
// thousand on one page, so 5000 is enough;
// links outside the window still take part in the "exactly the same URL" deduplication (seen), they just
// no longer take part in the "same endpoint, different parameter value" layer.
// The worst case is a few more candidates of the same endpoint getting in on a huge page: at most
// dataURLExtraCap of them, and by the time it reaches collect there is still maxPagesPerEndpoint as a
// per-endpoint instance cap to fall back on, so no link is lost.
const dataURLExtraDedupeLinks = 5000

// dataURLExtraAttr decides whether this data-* attribute name "ends in a URL-ish word".
// Names already in dataURLAttr do not count; that batch goes down the original path as before.
//
// A name has two gates to pass, see extractmore.go:
//
//	primary gate    the allow-list (readOnlyDataName): once the suffix is taken off the name, every word
//	                has to be a recognised read-only/navigation word
//	                (search, source, autocomplete, list, detail, cart ...), and one unfamiliar word makes
//	                the whole thing skipped.
//	                The old blacklist could never be finished (data-poweroff-url, data-refund-url,
//	                data-rollback-url ... sent not one GET before the change, while the name-blacklist
//	                version sent them all), so it was changed to "taken only if recognised".
//	secondary gate  the old destructive/action/resource verdict (skippedDataName): the likes of
//	                data-logoff-url, data-remove-url,
//	                data-image-url and data-cdn-url, kept as a supplement.
//
// This gate sits before the candidates are gathered, so a blocked attribute takes neither a booking-in
// slot nor a place among the candidates.
func dataURLExtraAttr(key string) bool {
	return dataURLExtraAttrWith(key, readOnlyDataName)
}

// dataURLExtraAttrWith is the body of dataURLExtraAttr, with the primary gate (the name word-list
// verdict) supplied by the caller.
// Production code always passes readOnlyDataName; a test passes a fake primary gate that "lets
// everything through", to verify that the secondary gate still blocks on its own,
// without having to change the global allow-list.
func dataURLExtraAttrWith(key string, stemAllowed func(stem string) bool) bool {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "data-") || dataURLAttr(k) {
		return false
	}
	name := strings.TrimPrefix(k, "data-")
	// Look at the suffix first and only go through the name gate on a match: the vast majority of data-*
	// (data-id, data-index, data-testid ...) could not possibly be a URL, and there is no need to split
	// each one of them into words -- the secondary gate allocates a slice every time, and putting it
	// first would make every data-* attribute on every page pay that cost for nothing.
	for _, w := range dataURLExtraNames {
		if name == w {
			return !skippedDataName(k) // a bare data-uri / data-api: there is no word in the name to pick
		}
		if strings.HasSuffix(name, "-"+w) {
			return stemAllowed(name[:len(name)-len(w)-1]) && !skippedDataName(k)
		}
	}
	return false
}

// linkSignature is one link's endpoint signature, by the same rule as the one collect uses to
// deduplicate.
func linkSignature(abs string) string {
	return endpointSignature("GET", abs, queryNamesOf(abs))
}

// looksLikePath sieves the value roughly, so JSON and template placeholders are not taken for URLs.
//
// Anything at all can be stuffed into a data-*: a JSON string, a template variable, plain text.
// Without the sieve the crawl queue is flooded with rubbish and the genuine links cannot get in.
func looksLikePath(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 512 {
		return false
	}
	// template placeholders and JSON are never wanted
	if strings.ContainsAny(v, "{}<>\n\t ") || strings.HasPrefix(v, "[") {
		return false
	}
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "http://") ||
		strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "../")
}
