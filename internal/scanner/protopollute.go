package scanner

import (
	"context"
	"net/url"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// ppMarker is the name of the mark written onto Object.prototype.
//
// It is fixed, because the checking code inside the browser reads it by name.
// The name is odd enough that it will not collide with a property of the page's own.
const ppMarker = "__rscanPP__"

// ppVectors holds the several common forms of prototype-chain pollution.
//
// They go in the fragment only. This one is a hard constraint:
// when __proto__[x]=1 is sent into the query string, every form on the Node side that merges query
// parameters into an object can be polluted, and the server's Object.prototype is shared by the
// whole site -- that would affect the other users of this site, which counts as a destructive
// action and is not something the scanner should do on their behalf.
// A fragment is never sent out with the request at all, so the server-side risk is zero, while
// client-side pollution is the road to DOM XSS in the first place, so nothing that ought to be
// tested is missing.
func ppVectors() []string {
	return []string{
		// the most common: the fragment is parsed as a query string and then merged into an object
		"?__proto__[" + ppMarker + "]=1",
		"?__proto__." + ppMarker + "=1",
		// gets around the forms that filter only the name __proto__
		"?constructor[prototype][" + ppMarker + "]=1",
		"?constructor.prototype." + ppMarker + "=1",
		// the forms where the whole fragment is a key-value pair outright
		"__proto__[" + ppMarker + "]=1",
		"constructor[prototype][" + ppMarker + "]=1",
	}
}

// probePrototypePollution probes whether the page has client-side prototype-chain pollution.
//
// The pollution itself is not XSS, it is a primitive: once something can be written onto
// Object.prototype, any later code that "reads an optional parameter" can be led astray -- a
// library's option merge, a template engine's default value and script src concatenation all
// belong to this class.
// The bounty platforms rate this one separately, so it is reported on its own, and the note spells
// out that it needs a gadget alongside it to become XSS.
func (s *Scanner) probePrototypePollution(ctx context.Context, pageURL string) {
	if s.ver == nil {
		return
	}
	clean := stripFragment(pageURL)
	for _, v := range ppVectors() {
		if ctx.Err() != nil {
			return
		}
		target := clean + "#" + v
		s.Stats.BrowserChecks.Add(1)
		res, err := s.ver.Visit(ctx, target, "")
		if err != nil || !res.Polluted {
			continue
		}

		// Only one report per host.
		//
		// This one was bought with three hundred and seven pieces of noise. Measured on post.ch:
		// the polluting code sits in the shared header script www.post.ch/api/headerjs, and every
		// page that loads that header is judged "polluted", so one library's problem was reported
		// three hundred and seven times.
		//
		// For the user that is a disaster: filing three hundred and seven reports off that gets you
		// banned outright by the project, while what really has to be filed is a single one -- one
		// unmaintained library, one shared asset, one fix point.
		//
		// Deduplicate by host rather than by page: the polluting code is a site-level asset, not a
		// page-level one.
		if !s.takePollutedHost(target) {
			return
		}

		evidence := "Object.prototype." + ppMarker + " was written"
		if res.PollutedBy != "" {
			// Write the root cause straight into the evidence. Saying only "it was polluted"
			// leaves the user to dig the pollution site out of a megabyte of bundled output
			// themselves; the hook has already captured the call stack, so there is no reason
			// not to tell them.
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
		return // one report per page is enough, the several forms are only different entrances to the same problem
	}
}

// ppVectorLooksSafe decides whether a vector really does act on the client side only.
//
// It is pulled out on its own so that it can be tested directly: get this judgement wrong and the
// pollution payload is sent to the server, and the consequence is somebody else's site being
// polluted, which is not our own affair.
func ppVectorLooksSafe(fragment string) bool {
	return !strings.ContainsAny(fragment, "?&") || strings.HasPrefix(fragment, "?")
}

// takePollutedHost decides whether this host is reporting prototype-chain pollution for the first
// time.
//
// The polluting code is usually a site-level shared script (measured on post.ch it is
// api/headerjs), so one report per host is enough. Returning false means this host has already been
// reported.
func (s *Scanner) takePollutedHost(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return true // when the host cannot be parsed out, do not deduplicate: better to over-report than to miss
	}
	host := strings.ToLower(u.Host)

	s.ppMu.Lock()
	defer s.ppMu.Unlock()
	if s.ppHosts == nil {
		s.ppHosts = map[string]bool{}
	}
	if s.ppHosts[host] {
		return false
	}
	s.ppHosts[host] = true
	return true
}

// pollutedHost decides whether this host has already been confirmed as prototype-chain pollutable.
//
// For the gadget verdict: one class of construct (the kind that reads an optional parameter with no
// default) only holds on the precondition that the prototype can be polluted, and the library
// version alone cannot decide it.
func (s *Scanner) pollutedHost(host string) bool {
	s.ppMu.Lock()
	defer s.ppMu.Unlock()
	return s.ppHosts[strings.ToLower(host)]
}

// PageHostPolluted decides whether the host a given page sits on is confirmed as prototype-chain
// pollutable.
//
// For the engine to filter the gadget sites mined statically: on a host that cannot be polluted
// those sites are only ordinary default-value handling, and reporting them is noise.
func (s *Scanner) PageHostPolluted(pageURL string) bool {
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" {
		return false
	}
	return s.pollutedHost(u.Host)
}
