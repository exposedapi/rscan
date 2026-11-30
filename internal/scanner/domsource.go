package scanner

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/verify"
)

// DOMTarget is a page waiting for DOM detection, together with the parameter names worth
// trying on that page.
type DOMTarget struct {
	URL    string
	Params []string
	// MsgShapes are messages built to match this page's own message handlers.
	//
	// When empty, only the generic shapes are delivered. When set, these are delivered as
	// well -- they are the only form that can possibly get into the kind of handler that
	// "checks the structure first, then does the work".
	MsgShapes []map[string]string
}

// slotKind describes the concrete way of "putting a value into the page".
type slotKind int

const (
	// slotFragmentWhole the whole fragment is the value: #VALUE
	slotFragmentWhole slotKind = iota
	// slotFragmentQuery the fragment holds a query string: #?name=VALUE
	//
	// This form is extremely common in Drupal facets, and in front-end routers of every kind.
	// The fragment is not sent to the server with the HTTP request, so it cannot be found in
	// the server log, a purely server-side scanner cannot see it at all either, and it can
	// only be tested in a browser.
	slotFragmentQuery
	// slotFragmentBare the fragment holds a bare key-value pair: #name=VALUE
	slotFragmentBare
	// slotQuery a real query string: ?name=VALUE, what is tested is the path by which the front-end script reads it
	slotQuery

	// ---- the following are not in the URL, they must be set up before the page scripts start running ----

	// slotWindowName window.name. Preserved across pages, the most classic controllable
	// input: the attacker can set it on their own page and then navigate over.
	slotWindowName
	// slotReferrer document.referrer. The URL of the referring page, fully controllable by the attacker.
	slotReferrer
	// slotPostMessage delivered through postMessage. Handlers for cross-window communication
	// often stuff the data they receive straight into innerHTML.
	slotPostMessage
	// slotStorage localStorage and sessionStorage.
	slotStorage
	// slotCookie document.cookie.
	slotCookie
)

// slot is one concrete injection position.
type slot struct {
	kind  slotKind
	param string
	taint string
}

// Label returns the data-source name used for display in the report.
func (s slot) Label() string {
	switch s.kind {
	case slotFragmentWhole:
		return "location.hash"
	case slotFragmentQuery:
		return "location.hash:?" + s.param
	case slotFragmentBare:
		return "location.hash:" + s.param
	case slotQuery:
		return "location.search:" + s.param
	case slotWindowName:
		return "window.name"
	case slotReferrer:
		return "document.referrer"
	case slotPostMessage:
		return "postMessage"
	case slotStorage:
		return "localStorage"
	case slotCookie:
		return "document.cookie"
	}
	return "unknown"
}

// IsURL says the value for this position comes in through the URL.
func (s slot) IsURL() bool {
	switch s.kind {
	case slotFragmentWhole, slotFragmentQuery, slotFragmentBare, slotQuery:
		return true
	}
	return false
}

// IsFragment says this position sits in the URL fragment.
//
// The fragment has one special property: it takes no part in the HTTP request at all, the
// server neither sees it nor can block it. The non-URL input sources do not go through the
// server either, so they are grouped into this same class.
func (s slot) IsFragment() bool { return s.kind != slotQuery }

// stripFragment removes the fragment already on the URL.
func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// buildSlots plans out every position to be tested on one page.
//
// All taints share the same random prefix and are told apart only by a different suffix at
// the end. The hook inside the browser decides "is this our data" by the prefix, and the Go
// side then looks up which parameter it was by the full taint. One prefix serves the needs of
// both sides at once.
func buildSlots(t DOMTarget, prefix string, maxParams int) []slot {
	names := dedupeNames(t.URL, t.Params, maxParams)

	i := 0
	next := func() string {
		s := prefix + taintSuffix(i)
		i++
		return s
	}

	slots := []slot{{kind: slotFragmentWhole, taint: next()}}
	for _, n := range names {
		slots = append(slots,
			slot{kind: slotFragmentQuery, param: n, taint: next()},
			slot{kind: slotQuery, param: n, taint: next()},
		)
	}
	// Each non-URL input source takes one position. They have nothing to do with parameter
	// names, so one per page is enough.
	for _, k := range []slotKind{
		slotWindowName, slotReferrer, slotPostMessage, slotStorage, slotCookie,
	} {
		slots = append(slots, slot{kind: k, taint: next()})
	}
	return slots
}

// NonURLSlots returns the positions that must be set up before the page scripts run.
func NonURLSlots(slots []slot) []slot {
	var out []slot
	for _, s := range slots {
		if !s.IsURL() {
			out = append(out, s)
		}
	}
	return out
}

// SourceTaintsFor turns the non-URL positions into the setup instructions the browser needs.
func SourceTaintsFor(slots []slot) verify.SourceTaints {
	var st verify.SourceTaints
	for _, s := range slots {
		switch s.kind {
		case slotWindowName:
			st.Name = s.probeValue()
		case slotReferrer:
			st.Referrer = s.probeValue()
		case slotPostMessage:
			st.Message = s.probeValue()
		case slotStorage:
			st.Storage = s.probeValue()
		case slotCookie:
			st.Cookie = s.probeValue()
		}
	}
	return st
}

// SourceTaintsWithPayload replaces one non-URL position with the real payload and leaves the rest empty.
func SourceTaintsWithPayload(s slot, value string) verify.SourceTaints {
	var st verify.SourceTaints
	switch s.kind {
	case slotWindowName:
		st.Name = value
	case slotReferrer:
		st.Referrer = value
	case slotPostMessage:
		st.Message = value
	case slotStorage:
		st.Storage = value
	case slotCookie:
		st.Cookie = value
	}
	return st
}

// taintSuffix generates a fixed-length, letters-only suffix.
//
// The fixed length is mandatory. When the suffix grows longer, prefix+"a" becomes prefix+"aa"'s
// prefix, while attribution works by substring matching, so the moment the 27th slot appears
// the slots before it start getting mixed up with one another.
// This trap is completely invisible while there are fewer than 26 slots, and is exposed the
// instant one input source is added.
//
// Letters only guarantees the taint as a whole contains nothing but letters and digits, so it
// is certain to pass through any encoder unchanged and come back alive.
func taintSuffix(i int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	n := len(letters)
	return string(letters[(i/n)%n]) + string(letters[i%n])
}

// dedupeNames merges the page's own query parameters, the candidate parameters handed in from
// outside, and the generic parameter names.
// The page's own parameters have the highest priority, the generic ones are only used to fill
// up the remaining quota.
func dedupeNames(rawURL string, extra []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] || len(out) >= limit {
			return
		}
		seen[n] = true
		out = append(out, n)
	}

	if u, err := url.Parse(rawURL); err == nil {
		var own []string
		for k := range u.Query() {
			own = append(own, k)
		}
		sort.Strings(own)
		for _, k := range own {
			add(k)
		}
	}
	for _, n := range extra {
		add(n)
	}
	for _, n := range commonFragmentParams {
		add(n)
	}
	return out
}

// commonFragmentParams are the parameter names front-end scripts most often read from the URL.
// When the page itself exposes no parameter, they serve as the fallback.
var commonFragmentParams = []string{
	"q", "s", "search", "query", "keyword", "keywords", "term", "text",
	"id", "name", "title", "msg", "message", "error", "lang", "locale",
	"url", "redirect", "next", "return", "callback", "ref", "from",
	"page", "tab", "view", "filter", "category", "path", "section", "data",
}

// FragmentSlots and QuerySlots split the positions to be tested into two groups, by whether
// they go into the fragment.
func FragmentSlots(slots []slot) []slot { return filterSlots(slots, true) }

// QuerySlots returns the positions that have to be written into the query string.
func QuerySlots(slots []slot) []slot { return filterSlots(slots, false) }

func filterSlots(slots []slot, frag bool) []slot {
	var out []slot
	for _, s := range slots {
		if !s.IsURL() {
			continue
		}
		if s.IsFragment() == frag {
			out = append(out, s)
		}
	}
	return out
}

// FragmentProbeURL puts taints into the fragment only, filling every fragment position at once.
//
// This probe is completely invisible to the server: a URL fragment is never sent out with the
// HTTP request at all. So it triggers no WAF rule and leaves no trace in the other side's
// access log, and many parameters can safely be packed in at once.
//
// The fragment is always built in the ?a=1&b=2 form. A script that reads the whole fragment
// gets this entire string, which contains every one of the taints; a script that parses the
// fragment gets a single taint. One fragment covers both styles of reading.
func FragmentProbeURL(base string, slots []slot) string {
	clean := stripFragment(base)
	var pairs []string
	whole := ""
	for _, s := range slots {
		switch s.kind {
		case slotFragmentQuery, slotFragmentBare:
			pairs = append(pairs, s.param+"="+s.probeValue())
		case slotFragmentWhole:
			whole = s.probeValue()
		}
	}
	if whole != "" {
		pairs = append(pairs, whole+"="+whole)
	}
	if len(pairs) == 0 {
		return clean
	}
	return clean + "#?" + strings.Join(pairs, "&")
}

// The maximum number of parameters one query string probe may carry.
//
// This cap was taught to us by real targets: pack a dozen-odd unfamiliar parameters into the
// URL at once and Akamai returns a block page outright. The very same page is completely
// normal when only the fragment is used, because the fragment is simply never sent to the
// server. The query string probe has to hold back.
const maxQueryProbeParams = 4

// QueryProbeURL splits the query string positions into a number of small batches, one URL per
// batch. An empty slice returned means there is no parameter suitable for probing.
func QueryProbeURL(base string, slots []slot) []string {
	clean := stripFragment(base)
	u, err := url.Parse(clean)
	if err != nil {
		return nil
	}

	var usable []slot
	for _, s := range slots {
		if s.kind == slotQuery && safeParamName(s.param) {
			usable = append(usable, s)
		}
	}
	if len(usable) == 0 {
		return nil
	}

	var out []string
	for i := 0; i < len(usable); i += maxQueryProbeParams {
		j := i + maxQueryProbeParams
		if j > len(usable) {
			j = len(usable)
		}
		uu := *u
		q := uu.Query()
		for _, s := range usable[i:j] {
			q.Set(s.param, s.probeValue())
		}
		uu.RawQuery = q.Encode()
		out = append(out, uu.String())
	}
	return out
}

// safeParamName filters out parameters whose name itself contains special characters.
// Drupal facet parameters such as f[0] carry square brackets, and once they are put into the
// query string a WAF very easily reads them as an attack signature, while they are almost
// never the entry point of a front-end XSS.
func safeParamName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// PayloadURL builds the URL carrying the real payload, for one single position.
func PayloadURL(base string, s slot, value string) string {
	clean := stripFragment(base)

	switch s.kind {
	case slotFragmentWhole:
		return clean + "#" + encodeFragment(value)
	case slotFragmentQuery:
		return clean + "#?" + s.param + "=" + encodeFragment(value)
	case slotFragmentBare:
		return clean + "#" + s.param + "=" + encodeFragment(value)
	case slotQuery:
		u, err := url.Parse(clean)
		if err != nil {
			return clean
		}
		q := u.Query()
		q.Set(s.param, value)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return clean
}

// encodeFragment percent-encodes every byte of the fragment content.
// Browsers handle the special characters inside a fragment inconsistently, and only encoding
// all of them guarantees that what the page script gets is exactly the string we wrote in.
func encodeFragment(s string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, len(s)*3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			out = append(out, c)
			continue
		}
		out = append(out, '%', hex[c>>4], hex[c&0x0f])
	}
	return string(out)
}

// domTargetParamKeep is the maximum number of candidate parameter names kept per DOM target.
//
// buildSlots only takes the first maxDOMParamsPerPage (12) of them per page: dedupeNames first
// puts in the names the page URL carries itself (at most 12), then one by one the ones from
// the list that have not appeared yet, until it is full. Among the first K (K >= 12) of the
// deduplicated list, at most "the number the URL carries itself" have already been put in, so
// there are always enough left over -- not one name past the Kth ever gets its turn. In other
// words, keeping the excess only costs memory: it used to copy the site-wide names once per
// target, measured at 8.5k pages x 3k names, which added 442MB to the heap.
//
// 64 is more than five times 12, which leaves plenty of room for names the page carries itself
// that also appear in the list and for blank entries in the list; that truncation preserves
// behaviour is held down by TestTruncationKeepsFirstTwelveIdentical over random inputs.
const domTargetParamKeep = 64

// BuildDOMTargets turns the crawl results into DOM detection targets.
//
// A target is not only "a page that was fetched". A form's submit URL, even if the crawler
// never visited it, is just as much a page whose front-end script reads parameters -- that is
// exactly where the search page in the real case came from: the home page carried a form whose
// action pointed at it, the parameter names were written in the form too, but no <a> tag
// linked to it at all, so crawling links alone could never reach it.
//
// Parameter names come from three sources, ordered by how much they can be trusted:
//  1. the page's own query string and form fields, the most accurate
//  2. the names mined out of this page's scripts, covering the parameters that exist only in
//     the front end. The mining has already ranked them by signal strength, that order is
//     kept here, they are not re-sorted alphabetically
//  3. the names that appeared anywhere on the site. Recognised high-value names (q, url,
//     redirect, lang and the like, see crawler.ParamNameScore) come first, those with the
//     same score are ordered by how many pages they appear on, and only then come the names
//     the site invented itself, ordered by page count as well
//
// Only the first domTargetParamKeep of them are kept per target (see that constant).
// dedupeNames then tops it up with a set of generic parameter names as a fallback.
func BuildDOMTargets(pages []string, points []*model.InjectionPoint, jsParams map[string][]string, handlers map[string][]crawler.MessageHandler) []DOMTarget {
	params := map[string]map[string]bool{}
	order := []string{}

	touch := func(raw string) string {
		key := stripFragment(raw)
		if _, ok := params[key]; !ok {
			params[key] = map[string]bool{}
			order = append(order, key)
		}
		return key
	}

	for _, p := range pages {
		touch(p)
	}
	for _, pt := range points {
		if pt.Location == model.LocHeader || pt.Location == model.LocCookie {
			continue
		}
		key := touch(pt.Base.URL)
		// The name of a path point is an internal pseudo-name (append / seg0..segN), and a
		// browser-side script can never read a parameter by that name; putting it in only
		// wastes a place among the 12 slots each page has and pushes the genuinely mined
		// names further back. The same goes for LocBrowser (its name is a source label such
		// as window.name).
		// The URL itself was already registered by the touch above, the DOM target is unchanged.
		// LocJSON is kept on purpose: a flat JSON field name may be exactly the parameter
		// name the front end reads.
		if isPseudoNameLocation(pt.Location) {
			continue
		}
		params[key][pt.Name] = true
	}
	for pageURL := range jsParams {
		touch(pageURL)
	}

	// The parameter names that appeared anywhere on the site, and how many pages each one
	// appears on. Front-end scripts often read the same batch of parameters on any page at
	// all, so they are taken as a fallback for every page, ordered after the page's own
	// parameters.
	freq := map[string]int{}
	for _, m := range params {
		for n := range m {
			freq[n]++
		}
	}
	counted := map[string]bool{}
	for pageURL, names := range jsParams {
		own := params[stripFragment(pageURL)]
		clear(counted)
		for _, n := range names {
			// One name counts only once on one page (and the ones already counted among the page's own points are not counted again)
			if counted[n] || own[n] {
				continue
			}
			counted[n] = true
			freq[n]++
		}
	}
	globalNames := rankGlobalNames(freq)

	out := make([]DOMTarget, 0, len(order))
	for _, key := range order {
		var own []string
		for n := range params[key] {
			own = append(own, n)
		}
		sort.Strings(own)

		merged := mergeDOMNames(own, jsParams[key], globalNames, domTargetParamKeep)
		// The message handlers mined on this page, built into message shapes that can be
		// caught.
		//
		// The taint value is left as a placeholder here: the real taint is only generated at
		// each probe, and is substituted in at the SourceTaintsFor step.
		var shapes []map[string]string
		if len(handlers) > 0 {
			shapes = BuildMessageShapes(handlers[key], msgShapeTaintPlaceholder)
		}
		out = append(out, DOMTarget{URL: key, Params: merged, MsgShapes: shapes})
	}
	return out
}

// isPseudoNameLocation judges whether this location's Name is an internal pseudo-name rather
// than a URL parameter name.
func isPseudoNameLocation(l model.ParamLocation) bool {
	return l == model.LocPath || l == model.LocBrowser
}

// rankGlobalNames orders the site-wide parameter names: the recognised high-value names come
// first (higher score first), the remaining names the site invented itself come after; within
// one tier the ones appearing on more pages come earlier, and the name itself is the final
// ordering, so the result is reproducible.
//
// Sorted once only, with each page taking the first few of it -- it must not be sorted once
// per page.
func rankGlobalNames(freq map[string]int) []string {
	names := make([]string, 0, len(freq))
	tier := make(map[string]int, len(freq))
	for n := range freq {
		names = append(names, n)
		if sc := crawler.ParamNameScore(n); sc >= crawler.HighValueParamScore {
			tier[n] = sc
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := names[i], names[j]
		if tier[a] != tier[b] {
			return tier[a] > tier[b]
		}
		if freq[a] != freq[b] {
			return freq[a] > freq[b]
		}
		return a < b
	})
	return names
}

// mergeDOMNames merges the three name lists -- the page's own, the page's scripts, the
// site-wide one -- into one in that order of priority, dropping duplicate names and blank
// entries, and keeping at most limit of them.
//
// The deduplication rule is identical to dedupeNames' (trim the surrounding whitespace first),
// so for the same limit what it takes out is exactly the same as "the three lists joined end
// to end as they are" -- it just no longer copies that long stretch which will never be used.
func mergeDOMNames(own, mined, globals []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{own, mined, globals} {
		for _, n := range list {
			n = strings.TrimSpace(n)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// DebugProbe is a description of a probe URL used for debugging.
type DebugProbe struct {
	URL    string
	Prefix string
	Slots  int
}

// ProbeURLForDebug builds one fragment probe URL by the real flow, for troubleshooting.
func ProbeURLForDebug(t DOMTarget) DebugProbe {
	prefix := "xqdebug01"
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	return DebugProbe{URL: FragmentProbeURL(t.URL, FragmentSlots(slots)), Prefix: prefix, Slots: len(slots)}
}

// probeValue is the probe value this position actually sends out.
//
// The taint itself is only used for attribution (it is the prefix of this value, so the
// attribution logic is unaffected), and the few harmless characters following it are there to
// answer "do the angle brackets survive".
// Without those characters, all that can be known is "the data flowed into a dangerous sink",
// not whether it goes through at all -- measurement shows this is exactly the source of one
// large class of false positives.
func (s slot) probeValue() string { return s.taint + angleProbe }

// maxMsgShapes is how many messages at most are built for one page.
//
// Each one means waiting for another round of delivery, while there are only a handful of
// handlers worth trying on one page. The cap is there so that some page with dozens of
// listeners installed cannot eat up all the time.
const maxMsgShapes = 6

// BuildMessageShapes builds messages that can be caught, following the mined handlers.
//
// The rule: a guard field is filled with the value it demands, every other field gets the
// taint. A guard field itself never gets the taint -- with the taint in it that branch is
// never entered and the whole construction is wasted.
//
// Only handlers that do not check the origin get a construction. For one that checks the
// origin, an off-site page cannot post into it, so however accurately the message is built it
// is of no use and only spends more delivery time for nothing.
func BuildMessageShapes(hs []crawler.MessageHandler, taint string) []map[string]string {
	var out []map[string]string
	seen := map[string]bool{}
	for _, h := range hs {
		if h.ChecksOrigin || len(h.Fields) == 0 || len(out) >= maxMsgShapes {
			continue
		}
		shape := map[string]string{}
		tainted := false
		for _, f := range h.Fields {
			if v, ok := h.Guards[f]; ok {
				shape[f] = v
				continue
			}
			shape[f] = taint
			tainted = true
		}
		// When every field is a guard there is nowhere left to put the taint, and this
		// construction tests no data flow at all.
		if !tainted {
			continue
		}
		key := fmt.Sprint(shape)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, shape)
	}
	return out
}

// msgShapeTaintPlaceholder is the taint placeholder used while building messages.
//
// The message shapes are built back in the crawl stage, while the taint is a random string
// generated on the spot at each probe, so the timing of the two does not line up. The
// placeholder goes in first and is replaced with this round's taint before delivery.
const msgShapeTaintPlaceholder = "__RSCAN_MSG_TAINT__"

// fillMessageShapes replaces the placeholder with the taint this probe actually uses.
func fillMessageShapes(shapes []map[string]string, taint string) []map[string]string {
	if len(shapes) == 0 || taint == "" {
		return nil
	}
	out := make([]map[string]string, 0, len(shapes))
	for _, sh := range shapes {
		cp := make(map[string]string, len(sh))
		for k, v := range sh {
			if v == msgShapeTaintPlaceholder {
				v = taint
			}
			cp[k] = v
		}
		out = append(out, cp)
	}
	return out
}
