package scanner

import (
	"context"

	"github.com/r1s1226/rscan/internal/model"
)

// Early-stage prototype-chain pollution / template injection probes.
//
// probePrototypePollution (protopollute.go) and probeTemplateInjection (dom.go) in the default flow
// always continue on a visit that errors or times out (the page state cannot be read), and the caller
// has no way of learning that "this step did not actually get done". The early stage cannot work that
// way: when the machine is busy and the browser priority has been lowered, those visits fail more
// easily, and once the ledger has noted a step as "done", the final stage will never top it up again.
//
// These are two "report success or failure" variants: the steps, the URLs and what they find are
// completely identical to the default ones (pinned by TestEarlyProbesReportSameFindingsAsDefault in
// domincr_test.go); the only difference is that every visit goes through judgeVisit, and a visit that
// errors / cannot read the page state / is blocked returns false (this step does not count as done,
// and it is counted into the early stage's failure / blocked statistics); only when every vector got
// a real result, not an error, not a timeout and not a block page, does it return true.
// The default stage does not come through here, it calls the default flow's functions as before.

// probePPEarly is the early-stage variant of probePrototypePollution. Returning true means this step
// really did get done.
func (s *Scanner) probePPEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string) bool {
	if s.ver == nil {
		return true
	}
	clean := stripFragment(pageURL)
	for _, v := range ppVectors() {
		if ctx.Err() != nil {
			return false
		}
		target := clean + "#" + v
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.Polluted {
			continue
		}
		if !s.takePollutedHost(target) {
			return true
		}
		evidence := "Object.prototype." + ppMarker + " was written"
		if res.PollutedBy != "" {
			evidence += "; pollution source: " + res.PollutedBy
		}
		s.record(&model.Finding{
			Kind:       model.KindDOM,
			Severity:   model.SevMedium,
			Confidence: model.ConfConfirmed,
			URL:        target,
			Method:     "GET",
			Location:   model.LocFragment,
			Param:      "__proto__",
			Context:    model.CtxUnknown,
			Evidence:   evidence,
			DOMSource:  "location.hash",
			DOMSink:    "Object.prototype",
			TriggerURL: pageURL,
			CURL:       "open in a browser: " + target,
			Remediation: "when parsing user data, reject the three key names __proto__, constructor and prototype, " +
				"or switch to Object.create(null) / Map to hold the parsed result. " +
				"Caution: on its own this is not XSS -- it is a primitive, it needs a " +
				"gadget that reads an optional parameter (a library's option merge, a template default value, script src concatenation) to become code execution. " +
				"Please find that link in the chain too when you submit the report." +
				" this one travels in the URL fragment, is never sent to the server, so neither a WAF nor the server log can block or record it.",
		})
		return true // one finding per page is enough
	}
	return true
}

// probeTemplateEarly is the early-stage variant of probeTemplateInjection. Returning true means this
// step really did get done.
func (s *Scanner) probeTemplateEarly(ctx context.Context, ph *domPhase, rec *domRecord, pageURL string, slots []slot, framework string) bool {
	var fragSlot *slot
	for i := range slots {
		if slots[i].kind == slotFragmentWhole {
			fragSlot = &slots[i]
			break
		}
	}
	if fragSlot == nil {
		return true
	}
	for _, pv := range templatePayloads() {
		if ctx.Err() != nil {
			return false
		}
		target := PayloadURL(pageURL, *fragSlot, pv)
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if s.judgeVisit(ph, rec, res, err) != stepOK {
			return false
		}
		if !res.TemplateEval {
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
		return true
	}
	return true
}
