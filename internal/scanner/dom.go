package scanner

import (
	"context"
	"net/url"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
	"github.com/r1s1226/rscan/internal/verify"
)

// The maximum number of parameter names tested on a single page. A browser visit is the most
// expensive operation in a whole scan round, but since all the taints go into one and the same URL
// at once, what this cap affects is URL length, not the number of visits.
const maxDOMParamsPerPage = 12

// sinkPayloads gives the payload matching each sink type.
//
// Different sinks need completely different shapes: innerHTML takes an HTML fragment,
// eval takes JS code, location takes a URL. Firing one and the same payload at every sink
// only misses everywhere.
func sinkPayloads(sink, token string) []string {
	// Every sink that parses its input as HTML wants the same shapes, so drive them all off
	// htmlSinks (anglegate.go), which is the canonical list. Naming only a few of them here left
	// jQuery.html, shadowRoot.innerHTML, iframe.srcdoc, DOMParser.parseFromString and the rest
	// falling through to the generic tail below, which carries no quote breakout at all -- a sink
	// gated as HTML up there has to be paid out as HTML down here.
	if htmlSinks[sink] {
		// innerHTML does not execute a script tag, a tag with an event handler is required.
		//
		// Both tag shapes are kept, because which of them fires depends on the sink: measured
		// against jQuery's .html(), <svg onload> did NOT run while <img src=x onerror> did, so
		// neither one on its own covers the ground.
		//
		// The data is often concatenated into an attribute of a tag the page is building, so the
		// quote has to be closed before the tag can be: both quote styles are tried. Without the
		// single-quoted form a sink like
		//     html += "<img src='/img/" + tainted + ".jpg'>"
		// is reported as a clean data flow and never exploited.
		return []string{
			"<svg onload=alert(" + token + ")></svg>",
			"<img src=x onerror=alert(" + token + ")>",
			"\"><svg onload=alert(" + token + ")></svg>",
			"\"><img src=x onerror=alert(" + token + ")>",
			"'><svg onload=alert(" + token + ")></svg>",
			"'><img src=x onerror=alert(" + token + ")>",
		}
	}
	switch sink {
	case "eval", "setTimeout", "setInterval", "Function",
		"jQuery.globalEval", "setAttribute:onerror":
		// These few take JS code. The data is often concatenated into a string literal,
		// so try both bare code and closing the quote first and then executing.
		return []string{
			"alert(" + token + ")",
			";alert(" + token + ");//",
			"\x22;alert(" + token + ");//",
			"\x27;alert(" + token + ");//",
		}
	case "script.src":
		// A <script> element runs what it fetches as code, so neither of the two URL payloads below
		// does anything here: javascript: is not fetched at all, and a data: URL typed text/html is
		// fetched and then dropped, because a script element will not execute an HTML media type.
		// It has to be a JavaScript media type.
		return []string{
			"data:text/javascript,alert(" + token + ")",
			"data:application/javascript,alert(" + token + ")",
		}
	case "location.assign", "location.replace", "location.href",
		"window.open", "a.href", "iframe.src",
		"form.action", "object.data", "setAttribute:href", "setAttribute:src",
		"setAttribute:action", "setAttribute:formaction":
		// These few take a URL. A pseudo-protocol is the only way out, an ordinary HTML fragment means nothing here.
		return []string{
			"javascript:alert(" + token + ")",
			"data:text/html,<svg onload=alert(" + token + ")>",
		}
	}
	return []string{
		"<svg onload=alert(" + token + ")></svg>",
		"<img src=x onerror=alert(" + token + ")>",
		"alert(" + token + ")",
	}
}

// locationForSource maps a front-end input source to a parameter location.
func locationForSource(name string) model.ParamLocation {
	switch {
	case strings.HasPrefix(name, "location.search"):
		return model.LocQuery
	case strings.HasPrefix(name, "location.hash"):
		return model.LocFragment
	case name == "document.cookie":
		return model.LocCookie
	}
	// window.name / document.referrer / postMessage / localStorage:
	// none of them is on the URL, marking them as fragment would be wrong.
	return model.LocBrowser
}

// domRemediation gives the remediation advice for each sink type.
func domRemediation(sink string) string {
	switch sink {
	case "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln":
		return "Assign through textContent instead. When HTML really does have to be inserted, run it through a mature sanitiser such as DOMPurify first, and do not write your own filtering rules."
	case "eval", "setTimeout", "setInterval":
		return "Do not execute user-controllable data as code. Pass setTimeout and setInterval a function rather than a string, and eval should simply be taken out."
	case "location.assign", "location.replace":
		return "Validate the protocol of the destination URL before redirecting, allow only http and https, and prefer an allow-list of site-relative paths."
	case "img.src", "object.data":
		// The wording must make clear that it is not XSS. Written up as XSS someone will take it
		// and file a report, which then gets rejected, and it drags down the credibility of the
		// genuine findings that follow.
		return "Caution: this one is not XSS -- javascript: and data:text/html on this sink " +
			"do not execute either, and this is an attribute assignment rather than HTML parsing, so there is no syntactic position to break out of. " +
			"The real impact is that an attacker can make the victim's browser load an arbitrary URL: probing the internal network, leaking the Referer, " +
			"using it as a tracking pixel. The fix is to validate the protocol and host of the URL, and allow only your own image domain."
	}
	return "Avoid handing user-controllable data straight to an interface that parses HTML or executes code."
}

// ScanDOM detects DOM XSS with runtime taint tracking.
//
// This class of vulnerability happens entirely inside the browser: the HTML the server returns is
// clean, it is the page's own script that stuffs controllable data such as location.hash into
// innerHTML. Looking at the server response alone will never find it, and a URL fragment is never
// sent to the server at all, so not even a packet capture shows it -- the page really has to be run.
func (s *Scanner) ScanDOM(ctx context.Context, targets []DOMTarget) {
	if s.ver == nil {
		return
	}
	sem := make(chan struct{}, s.cfg.BrowserPool)
	var wg sync.WaitGroup

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t DOMTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanDOMTarget(ctx, t)
		}(t)
	}
	wg.Wait()
}

func (s *Scanner) scanDOMTarget(ctx context.Context, t DOMTarget) {
	if ctx.Err() != nil {
		return
	}
	// the prefix has to be random enough not to collide with the page's own content, and is also passed as a whole to the browser hook for matching
	prefix := "xq" + detect.RandToken(8)
	slots := buildSlots(t, prefix, maxDOMParamsPerPage)
	if len(slots) == 0 {
		return
	}
	done := map[string]bool{}
	// the switch is tracked per host the page sits on: another host being blocked should not cost this host its query string round.
	pageHost := hostOf(t.URL)

	// round one: fragment probing, and at the same time setting up the non-URL input sources.
	//
	// Putting these two classes into one visit makes sense: a fragment takes no part in the HTTP
	// request, and window.name, referrer, postMessage, storage and cookie do not go through the
	// server either. They are completely invisible on the target side and trigger no protection,
	// so they can all be tested in one go.
	fragSlots := FragmentSlots(slots)
	nonURL := NonURLSlots(slots)
	if len(fragSlots) > 0 || len(nonURL) > 0 {
		s.Stats.BrowserChecks.Add(1)
		src := SourceTaintsFor(nonURL)
		// messages built to match the page's own handlers, filled in with this probe's taint.
		//
		// A generic probe cannot get into the "validate the structure first, then do the work" class of handler; these few are the ones that can.
		for _, sl := range nonURL {
			if sl.kind == slotPostMessage {
				src.MessageShapes = fillMessageShapes(t.MsgShapes, sl.probeValue())
				break
			}
		}
		res, err := s.ver.VisitWithSources(ctx,
			FragmentProbeURL(t.URL, fragSlots), prefix, src)
		if err == nil {
			if res.Blocked {
				s.noteBlocked(t.URL)
				// the fragment visit itself was blocked, so return for this page right away and the query string round goes undone as well (identical to before).
				// If this block happens to disable the host, record truthfully that it really did lose a round, so the coverage record has something to stand on.
				if len(QueryProbeURL(t.URL, QuerySlots(slots))) > 0 {
					s.queryRoundSkipped(pageHost)
				}
				return
			}
			// while we are here, note the libraries and versions the page actually loaded.
			//
			// This is the precondition for judging a "known exploitable gadget" -- recognising that jQuery is in use is of little help,
			// recognising that it is 3.2.1 is what helps, since the known techniques are all tied to version ranges.
			s.noteLibs(t.URL, res.Libs)
			s.processSinks(ctx, t.URL, slots, res, done)

			// prototype pollution: a completely different class of primitive, unrelated to character reflection.
			//
			// Tried on the fragment only -- sending it into the query string could pollute the
			// server-side Object.prototype, which is shared site-wide and would affect the other
			// users of this site.
			s.probePrototypePollution(ctx, t.URL)

			// when the page uses a front-end template framework, try template injection once as well.
			// This class of problem needs neither angle brackets nor quotes, and an ordinary character-survival check does not show it.
			if res.Framework != "" {
				s.probeTemplateInjection(ctx, t.URL, slots, res.Framework)
			}
		}
	}

	// round two: query string probing. This round really does go to the server and may be blocked
	// by the protection, so it is split into small batches, and once a block is confirmed the whole
	// thing stops rather than hitting the wall over and over.
	//
	// When the round is skipped entirely because the host was disabled, or is cut off half way, it goes on the list of "the query string round was skipped" (the coverage record only reports these hosts):
	// a switch that is off with no page affected at all, or a DOM stage that never ran, is not a coverage gap either way.
	queryURLs := QueryProbeURL(t.URL, QuerySlots(slots))
	if len(queryURLs) == 0 {
		return
	}
	if s.queryProbeDisabled(pageHost) {
		s.queryRoundSkipped(pageHost)
		return
	}
	for _, u := range queryURLs {
		if ctx.Err() != nil {
			return
		}
		if s.queryProbeDisabled(pageHost) {
			s.queryRoundSkipped(pageHost)
			return
		}
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, u, prefix)
		if err != nil {
			continue
		}
		if res.Blocked {
			s.noteBlocked(u)
			continue
		}
		s.processSinks(ctx, t.URL, slots, res, done)
	}
}

// urlSinks are the sinks that take a URL. They put an extra requirement on where the taint lands.
var urlSinks = map[string]bool{
	"a.href": true, "script.src": true, "iframe.src": true, "img.src": true,
	"form.action": true, "object.data": true, "location.href": true,
	"location.assign": true, "location.replace": true, "window.open": true,
	"setAttribute:href": true, "setAttribute:src": true,
	"setAttribute:action": true, "setAttribute:formaction": true,
}

// controlsURLStart decides whether the taint occupies the start of this URL.
//
// This is the make-or-break line for the URL class of sink. The javascript: pseudo-protocol only
// takes effect when it fills the whole URL; landing in the middle of /page?x=<taint> it is just a
// piece of ordinary text, and the browser treats it as a relative path.
//
// The consequence of not making this check has been measured: plenty of sites concatenate the
// current page URL back into some link (language switcher, share button, canonical), so adding any
// one parameter at all to the URL makes it appear in some a.href. The scanner would then report
// hundreds of "any parameter flows into a.href" across dozens of pages, all of it noise.
func controlsURLStart(value, taint string) bool {
	v := strings.TrimSpace(value)
	// leading control characters get ignored by the browser, and attackers often use them to get past a prefix check
	v = strings.TrimLeft(v, string([]byte{0x20, 0x09, 0x0a, 0x0d, 0x0c, 0x0b}))
	return strings.HasPrefix(v, taint)
}

// processSinks attributes the sinks captured in one visit one by one and tries to confirm them.
func (s *Scanner) processSinks(ctx context.Context, pageURL string, slots []slot, res verify.VisitResult, done map[string]bool) {
	final := offSiteRedirect(pageURL, res.URL)
	for _, h := range res.Hits {
		sink := h.SinkName()
		if sink == "" {
			continue
		}
		sl, ok := attribute(slots, h.Value)
		if !ok {
			continue
		}
		// the URL class of sink: when the taint does not hold the start of the value, execution
		// must actually be confirmed before anything is reported.
		//
		// Probing is done in batches, with many taints put into the fragment at once, so at the
		// "whole fragment" position the taint naturally is not at the start -- but the real payload
		// #javascript:alert(1) is at the start. Going by the probe position alone would kill off
		// real vulnerabilities of this class, so it was changed to let the confirmation step decide:
		// if it goes through, report it; if it does not, the application concatenated its own URL
		// back in and this is not an injection point.
		requireConfirm := urlSinks[sink] && !controlsURLStart(h.Value, sl.taint)

		// when the taint lands in the query value of some URL, execution likewise has to be
		// confirmed before anything is reported.
		//
		// Content at this position is certain to be percent-encoded -- without the encoding the URL
		// itself would fall apart -- so angle brackets never come out and it does not go through.
		// Third-party analytics pixels are the main source of this class of misjudgement: the page
		// stuffs its own URL and the referrer into the query string of the telemetry request, so
		// anything that got into the address bar "flows into innerHTML".
		if taintInsideURLQuery(h.Value, sl.taint) {
			requireConfirm = true
		}

		key := sl.Label() + "|" + sink
		if done[key] {
			continue
		}
		done[key] = true

		// if the angle brackets did not survive, the class of sink that depends on tag injection
		// simply does not go through. The decision is still handed to the confirmation step rather
		// than reported outright -- should it really execute, our judgement was wrong, and then it
		// ought to be reported.
		if needsAngle(sink) && !angleSurvived(h.Value, sl.taint) {
			requireConfirm = true
		}
		// the taint really did flow to the sink, so have a look at whether it is the one some known gadget needs.
		s.noteGadgetSink(pageURL, sink)
		s.confirmDOM(ctx, pageURL, final, sl, sink, h.Value, requireConfirm)
	}
}

// noteBlocked records one visit blocked by the WAF.
func (s *Scanner) noteBlocked(u string) {
	n := s.Stats.Blocked.Add(1)
	if n == 1 {
		s.Log("Warning: request blocked by the WAF (%s)", u)
	}
	// once consecutive blocks reach a certain point, give up on this host.
	//
	// The consequence of not giving up has been measured: scanning franceinfo it was blocked more
	// than six thousand seven hundred times, the scanner spun against the firewall the whole way,
	// and in the end reported "no vulnerabilities found". That sentence means nothing in this
	// situation, and hitting the wall continuously may get the other side to tighten its policy,
	// taking the chance of testing by hand down with it.
	if s.guard != nil && s.guard.blocked(u) {
		s.Log("gave up on %s: blocked %d times in a row, pressing on is pointless and the result would not be trustworthy.",
			hostOf(u), blockTripThreshold)
		s.Log("      you can try: lower the rate --rate 2, supply a valid session with --cookie, or switch to a different source IP.")
	}
	// this host's cumulative blocks have reached the threshold, which says the query string probing
	// route does not work on it, so stop it in good time: it saves time and avoids provoking the
	// other side's protection policy any further.
	//
	// Counted per host rather than with the global n above: a few blocks on one CDN host in a
	// wildcard scan should not cost the remaining hosts this round along with it. Stats.Blocked is
	// still a global total, used only for display. In a single-host scan the two ways of counting
	// are equivalent (every block lands on the same host).
	s.noteQueryProbeBlock(u)
}

// blockedThreshold is the block-count threshold for stopping query string probing on a host (cumulative per host).
const blockedThreshold = 3

// attribute decides which position one sink match came from.
//
// If several taints appear in the sink value at once, the script is reading the whole fragment
// rather than one parameter, and it is then attributed to the "whole fragment" position; otherwise
// the same problem would be reported over and over as a great many separate items.
func attribute(slots []slot, sinkValue string) (slot, bool) {
	var matched []slot
	for _, sl := range slots {
		if sl.taint != "" && strings.Contains(sinkValue, sl.taint) {
			matched = append(matched, sl)
		}
	}
	switch len(matched) {
	case 0:
		return slot{}, false
	case 1:
		return matched[0], true
	}
	for _, sl := range matched {
		if sl.kind == slotFragmentWhole {
			return sl, true
		}
	}
	return matched[0], true
}

// confirmDOM confirms exploitability for one "the taint has reached the sink" lead.
func (s *Scanner) confirmDOM(ctx context.Context, pageURL, finalURL string, sl slot, sink, evidence string, requireConfirm bool) bool {
	// a payload in the query string really does go to the server, so recon mode does not fire it.
	// A fragment is different: it takes no part in the HTTP request at all, and firing it is
	// invisible to the server, so since it neither exposes a signature nor triggers the protection,
	// confirmation goes ahead as usual.
	if s.Mode == ModeRecon && !sl.IsFragment() {
		if requireConfirm {
			// a payload in the query string goes to the server, recon mode does not fire it, and so there is no way to confirm.
			// And this data flow is of the "only counts once confirmed" class, so it has to be dropped.
			return false
		}
		s.recordDOM(pageURL, finalURL, sl, sink, evidence, "",
			PayloadURL(pageURL, sl, "rscan-taint"), model.ConfInjectable)
		return false
	}

	token := payload.NewToken()

	for _, pv := range sinkPayloads(sink, token) {
		if ctx.Err() != nil {
			return false
		}
		target := PayloadURL(pageURL, sl, pv)
		s.Stats.BrowserChecks.Add(1)

		var ok bool
		var err error
		if sl.IsURL() {
			ok, err = s.ver.ConfirmURL(ctx, target, token)
		} else {
			// a non-URL source needs the payload written into a position such as window.name, with the URL itself kept clean.
			target = pageURL
			var res verify.VisitResult
			res, err = s.ver.VisitWithSources(ctx, pageURL, "", SourceTaintsWithPayload(sl, pv))
			if err == nil {
				ok = hasExecToken(res, token)
			}
		}
		if err != nil || !ok {
			continue
		}
		s.Stats.BrowserConfirm.Add(1)
		s.recordDOM(pageURL, finalURL, sl, sink, evidence, pv, target, model.ConfConfirmed)
		return true
	}

	if requireConfirm {
		// a URL class of sink where the taint does not hold the start, and the payload really does not go through.
		// This says the application merely concatenated its own URL back in, it is not an injection point, so do not report it.
		return false
	}

	// could not get it to execute, but user-controllable data really did flow into a dangerous interface.
	// This lead is worth recording: it may just be that the current payload did not get past the sanitising, and from another angle it may still be exploitable.
	s.recordDOM(pageURL, finalURL, sl, sink, evidence, "",
		PayloadURL(pageURL, sl, "rscan-taint"), model.ConfPossible)
	return false
}

func (s *Scanner) recordDOM(pageURL, finalURL string, sl slot, sink, evidence, pv, target string, conf model.Confidence) {
	// the same data flow pattern repeats dozens of times on a templated site, and a few instances are enough to locate it.
	// execution confirmed is not subject to the limit: that is a firm verdict and should not be folded away.
	if conf != model.ConfConfirmed {
		if keep, _ := s.takeDOMPattern(sl.Label(), sink); !keep {
			return
		}
	}

	sev := domSeverity(sl.kind, conf, sink)

	source := sl.Label()
	f := &model.Finding{
		Kind:        model.KindDOM,
		Severity:    sev,
		Confidence:  conf,
		URL:         target,
		Method:      "GET",
		Location:    locationForSource(source),
		Param:       source,
		Payload:     pv,
		Context:     model.CtxUnknown,
		Evidence:    trimEvidence(evidence),
		TriggerURL:  pageURL,
		FinalURL:    finalURL,
		DOMSink:     sink,
		DOMSource:   source,
		CURL:        "open in a browser: " + target,
		Remediation: domRemediation(sink),
	}
	f.Remediation += sourceNote(sl)
	if s.record(f) {
		s.Log("[%s] DOM XSS %s, %s flows into %s", strings.ToUpper(string(conf)), pageURL, source, sink)
	}
}

func trimEvidence(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}

// hasExecToken decides whether the execution of the target token was captured in one visit.
func hasExecToken(res verify.VisitResult, token string) bool {
	for _, h := range res.Hits {
		if h.IsExec() && strings.Contains(h.Value, token) {
			return true
		}
	}
	return false
}

// templatePayloads are the probe payloads for client-side template injection.
//
// The values are all arithmetic rather than alert: a template engine evaluates {{...}} as an
// expression, and the computed result appearing on the page proves the injection holds. This step
// needs no script execution at all, so it is harmless just the same.
func templatePayloads() []string {
	const mark = "__RSCAN_EVAL_"
	return []string{
		"{{'" + mark + "'+42*42+'__'}}",
		"${'" + mark + "'+42*42+'__'}",
		// the numeric part of the marker has to be computed by an expression, it cannot be hard-coded.
		//
		// The criterion is "__RSCAN_EVAL_1764__ can be found in the page HTML". The moment the
		// payload carries that literal, any page that reflects the input back matches -- even one
		// that only assigns textContent, which is not a vulnerability at all. It produced a false
		// positive on a real site once. Written as 42*42, the marker appearing on the page can only
		// be the result of evaluation.
		"{{constructor.constructor('return \"" + mark + "\"+42*42+\"__\"')()}}",
	}
}

// probeTemplateInjection detects client-side template injection.
//
// Frameworks such as AngularJS and Vue evaluate the {{...}} in a page as an expression.
// Once user data lands in a template region, the expression an attacker writes gets executed --
// before AngularJS 1.6 this could escape the sandbox outright for arbitrary code execution, and
// later versions are still enough to read the data in the scope.
//
// This class of problem is completely invisible to an ordinary character-escaping check: template
// injection needs no angle brackets and no quotes either, only a pair of braces.
func (s *Scanner) probeTemplateInjection(ctx context.Context, pageURL string, slots []slot, framework string) {
	// the fragment position only. A fragment is not sent to the server and triggers no protection.
	var fragSlot *slot
	for i := range slots {
		if slots[i].kind == slotFragmentWhole {
			fragSlot = &slots[i]
			break
		}
	}
	if fragSlot == nil {
		return
	}

	for _, pv := range templatePayloads() {
		if ctx.Err() != nil {
			return
		}
		target := PayloadURL(pageURL, *fragSlot, pv)
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if err != nil || !res.TemplateEval {
			continue
		}

		f := &model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevHigh,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "template expression",
			Payload:    pv,
			Context:    model.CtxUnknown,
			Evidence:   "the page rendered the computed result of the expression, which shows the template engine executed the injected expression",
			TriggerURL: pageURL,
			DOMSink:    framework + " template evaluation",
			DOMSource:  "location.hash",
			CURL:       "open in a browser: " + target,
			Remediation: "do not concatenate user data into a template string. " +
				"In AngularJS bind data with ng-bind or {{::value}} instead of concatenating a template, " +
				"and in Vue use v-text instead of v-html and dynamic template compilation. " +
				"Template injection needs neither angle brackets nor quotes, only a pair of curly braces, and ordinary character escaping cannot block it.",
		}
		s.record(f)
		return
	}
}

// taintInsideURLQuery decides whether the taint lands in the query value of a URL.
//
// Criterion: take out the "word" the taint sits in (bounded by whitespace, quotes and angle
// brackets); the word containing :// says it is a URL; the taint also appearing after the question
// mark says it is the value of some query parameter.
//
// Measured basis: all five DOM reports on one insurance site came out of the same third-party
// pixel; sending < in, what came back was %253C -- double-encoded, with not one raw angle bracket
// anywhere in the document.
func taintInsideURLQuery(value, taint string) bool {
	i := strings.Index(value, taint)
	if i < 0 {
		return false
	}
	// take out the stretch of "contiguous text" the taint sits in. Quotes, angle brackets and whitespace are all natural boundaries:
	// escaping out really does depend on exactly these characters, and the moment one of them appears, what follows is no longer the same string.
	start := strings.LastIndexAny(value[:i], "\t\n\r\"'<> ") + 1

	end := strings.IndexAny(value[i:], "\t\n\r\"'<> ")

	if end < 0 {
		end = len(value)
	} else {
		end += i
	}
	token := value[start:end]

	q := strings.IndexByte(token, '?')
	if q < 0 || i-start <= q {
		return false // the taint is not after the question mark, so there is no question of it landing in the query string
	}
	// the stretch in front of the question mark has to look like a URL.
	//
	// This used to recognise only the form with :// in it, which missed two shapes that are very
	// common on real sites: one is hm.baidu.com/hm.gif?... with the protocol left off, the other is
	// the page URL percent-encoded and then stuffed into a parameter of another URL
	// (u=https%3A%2F%2F...) -- the latter has no :// anywhere in the whole string. Measured on
	// dongchedi.com it is exactly this: Baidu analytics encodes the current page URL into the
	// telemetry request, so any query parameter at all "flows into Function", with five items
	// reported on one page, each under a different parameter name. Change the parameter name and you
	// get another finding, and that shape by itself says the problem is not in the parameter.
	head := token[:q]
	if strings.Contains(head, "://") {
		return true
	}
	// with no protocol, require it to at least look like host/path: a dot or a slash, and
	// an equals sign having appeared between the taint and the question mark -- only that
	// says this is a real query string and not a sentence that happens to contain a question mark.
	if !strings.ContainsAny(head, "./") {
		return false
	}
	// mind the index base: q is relative to token, i is relative to the whole value,
	// so comparing them means converting i back to a position inside token. Mixing them slices out
	// a completely unrelated stretch of text, and the verdict goes haywire with it -- this was
	// tripped over once here, and a test caught it.
	return strings.Contains(token[q:i-start], "=")
}

// offSiteRedirect returns the URL after following the redirects, but only returns it when it went to a different host.
//
// A same-host redirect (adding a slash, switching the language directory) means nothing to the
// user, and written into the report it is only noise. Cross-host is a completely different matter:
// the URL written in the report and the URL where the problem actually is are not the same site,
// and filing a bounty on it would file against the wrong project. Measured: an article on
// blogs.bing.com 301s to azure.microsoft.com, while the report had only the former.
func offSiteRedirect(requested, final string) string {
	if final == "" || final == requested {
		return ""
	}
	a, err1 := url.Parse(requested)
	b, err2 := url.Parse(final)
	if err1 != nil || err2 != nil {
		return ""
	}
	if strings.EqualFold(a.Hostname(), b.Hostname()) {
		return ""
	}
	return final
}

// sourceNote appends a note aimed at the particular data source.
//
// This used to split only on "whether it is a query string" and apply the URL fragment line to
// everything else. But cookie, storage and window.name are not in the URL at all -- a finding with
// a cookie source carrying "a URL fragment is never sent to the server" gives the report away at a
// glance. That is exactly how it was printed in a screenshot taken in the field.
//
// More important is the precondition for the cookie and storage classes. An attacker standing on
// their own domain cannot write the victim's cookie or localStorage, so this class of data flow
// does not stand on its own and some other route has to put the data in first. Without spelling
// that out, filing a bounty on it gets rejected outright.
func sourceNote(sl slot) string {
	switch sl.kind {
	case slotQuery:
		return ""
	case slotStorage, slotCookie:
		return " precondition: the attacker cannot write to this storage location of the victim cross-site, so this data flow does not stand on its own." +
			" To exploit it for real, you first have to find the route that writes the data in -- for instance a page on the site that stored a URL parameter away, " +
			"or a controllable write point on a sibling subdomain. Please fill that link in before submitting a report."
	case slotWindowName, slotReferrer:
		return " this source is directly controllable by the attacker: set the value on their own page and lure the victim over, no precondition at all."
	case slotPostMessage:
		return " this handler does not check the message origin, any page can post data into it." +
			" The scanner delivered and observed it from an external origin (a sandbox iframe, origin null), it did not send to itself."
	default:
		return " note that a URL fragment is never sent to the server, so neither a WAF nor the server log can block or record this class of attack, and the fix can only be made on the front end."
	}
}

// domSeverity assigns the severity of one DOM finding.
//
// It was pulled out into a function of its own so it can be tested directly -- the "storage class
// is capped" check in the severity rules is the kind someone later removes offhand, so there has to
// be a test pinning it down.
// nonExecutingDOMSinks are the sinks where "even a taint flowing in cannot execute code".
//
// This one was bought with a false positive, and it is the second time for the same fault:
// on the Reflected side, because only the attribute name was looked at and not the element,
// <img src> had already been reported as a High "the javascript: pseudo-protocol can be used"
// (see urlAttrExec in the detect package). The DOM side is a separate body of code and was not
// changed along with it at the time, so we fell for it a second time -- measured on
// cafe.example.com/common/storyphoto/viewer.html, location.search:src -> img.src was reported as a
// Medium DOM XSS.
//
// That page is 669 bytes in total, and what it does is
//
//	document.getElementById("viewer").src = decodeURIComponent(srcName)
//
// javascript: in img.src does not execute in any modern browser, and data:text/html does not
// either; moreover this is an attribute assignment rather than HTML parsing, so the <x> in the
// evidence has nowhere at all to break out.
//
// Lowered to Low rather than dropped: being able to make the victim's browser load an arbitrary URL
// is still a problem (probing the internal network, leaking the Referer, acting as a tracking
// pixel), it just is not XSS and should not be reported as XSS.
//
// script.src is deliberately not in this table: assigning a URL to it really does load and execute
// that code, which is code execution for real and a completely different matter from img.src.
var nonExecutingDOMSinks = map[string]bool{
	"img.src":     true,
	"object.data": true,
}

func domSeverity(kind slotKind, conf model.Confidence, sink string) model.Severity {
	sev := severityFor(model.KindDOM, conf)
	if conf == model.ConfPossible {
		sev = model.SevLow
	}
	// a sink that simply cannot execute code is Low across the board.
	//
	// This step has to come before the other downgrades: what it says is not "this chain is missing
	// a link" but "this sink is not XSS's way out at all".
	if nonExecutingDOMSinks[sink] {
		return model.SevLow
	}
	// cookie and storage sources are capped at Medium.
	//
	// Not because the sink is not dangerous, but because this chain is missing a link: an attacker
	// standing on their own domain cannot write the victim's cookie or localStorage. The scanner
	// writes the value in itself and then observes, and that step has no corresponding attack
	// technique in reality, so some other route has to put the data in first. Reported as High, a
	// bounty submission gets rejected, and it drags down the credibility of the genuine findings
	// that follow.
	//
	// Not lowering it to Low is deliberate: storing a URL parameter into a cookie is a very common
	// pattern on a site, filling in that link makes it a vulnerability for real, and pressing it too
	// low gets it skipped straight over.
	if kind == slotStorage || kind == slotCookie {
		if sev == model.SevHigh || sev == model.SevCritical {
			sev = model.SevMedium
		}
	}
	return sev
}
