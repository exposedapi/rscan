// Package scanner orchestrates the whole detection flow.
package scanner

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
	"github.com/r1s1226/rscan/internal/verify"
)

// The maximum number of payloads tried on a single reflection site.
// The probe has already filtered out the templates that cannot possibly hold, so the first few of
// what is left are enough; any more is just wasting budget.
const maxPayloadsPerPoint = 3

// Verifier is the abstraction over the headless browser verifier, so it can be replaced in tests.
type Verifier interface {
	// ConfirmRequest loads one request and judges whether the token really executed in the browser.
	ConfirmRequest(ctx context.Context, r *model.Request, token string) (bool, error)
	// ConfirmURL loads one URL and judges whether the token really executed.
	ConfirmURL(ctx context.Context, rawURL, token string) (bool, error)
	// Visit loads one URL and returns the page state together with the events captured, for DOM taint tracking.
	Visit(ctx context.Context, rawURL, taint string) (verify.VisitResult, error)
	// VisitWithSources sets up non-URL input sources such as window.name and referrer while visiting the page.
	VisitWithSources(ctx context.Context, rawURL, taint string, src verify.SourceTaints) (verify.VisitResult, error)
}

// Stats is the process tally of one scan.
type Stats struct {
	PointsTested   atomic.Int64 // injection points tested
	PointsReflect  atomic.Int64 // injection points that reflect
	PointsProtect  atomic.Int64 // reflects, but cannot be exploited because it was encoded
	PayloadsSent   atomic.Int64 // payload requests sent
	BrowserChecks  atomic.Int64 // headless browser verifications
	BrowserConfirm atomic.Int64 // times the browser confirmed execution
	Blocked        atomic.Int64 // times blocked by the WAF
	Escalations    atomic.Int64 // times a block escalated to the evasion tier
	ShortProbes    atomic.Int64 // times short probes were sent as a follow-up because the probe was truncated
	SeqProbes      atomic.Int64 // times an inert probe was sent as a follow-up to confirm whether a multi-character sequence gets through
	// PointsPartial is the number of injection points that reflect but whose verdict is
	// unreliable: the probe did not come back in full, so some characters have no verdict, or a
	// site still worth probing was left unasked when the per-point sequence budget ran out.
	// Either way it is not "protection holds", which is what the separate count is for.
	PointsPartial atomic.Int64
	// ProbesInconclusive is the number of injection points that are inconclusive because the target
	// is rate limiting (HTTP 429, or a 503 carrying Retry-After): they are neither "no reflection"
	// nor "protection holds". AuxInconclusive is the number of times auxiliary probes
	// (param discovery / combo / stored / blind) likewise reached no conclusion because of rate
	// limiting; the unit is different, so they are counted separately.
	ProbesInconclusive atomic.Int64
	AuxInconclusive    atomic.Int64
}

// Scanner is the scan orchestrator.
type Scanner struct {
	cfg *config.Config
	cli *httpx.Client
	ver Verifier
	Log func(format string, args ...any)
	// Verbose is the detail only needed when tracking a problem down; it is not printed by default.
	//
	// Reflections that do not go through travel down this channel: one real scan can have several
	// hundred of them, and mixed into the normal output they would flood the screen, but when
	// working out "why not one of them goes through", these details are the only thing to go on.
	Verbose func(format string, args ...any)
	// Mode decides whether to go on sending attack payloads beyond reconnaissance. Reconnaissance only by default.
	Mode Mode
	// recon holds the per-parameter reconnaissance verdicts, keyed by injection point ID. The combo
	// analysis uses it to get the context and the chars kept from probing each parameter on its own.
	recon map[string]*reconInfo
	// reconPoints holds the injection points themselves, keyed the same way as recon.
	// The outlier analysis needs it to trace the URL and the parameter name back; with the verdict
	// alone there is no telling where it came from.
	reconPoints map[string]*model.InjectionPoint

	// guard cuts the losses when the target keeps blocking, counted per host.
	guard *blockGuard
	// qp is the per-host query string probe switch (see queryprobe.go) and carries its own lock.
	qp queryProbeState
	// rl is the per-host "inconclusive because of rate limiting" count (see ratelimit.go) and carries its own lock.
	rl rlTally

	// gadgetHits are the known exploitable gadgets that matched; gadgetSeen is used to deduplicate.
	gadgetHits []MatchedGadget
	// libSightings are the library versions observed.
	//
	// Recorded only, never judged: whether a prototype-pollution gadget holds is not known until the
	// pollution probing has finished, so the verdict is deferred to Gadgets(), when the report is
	// produced.
	libSightings []libSighting
	gadgetSeen   map[string]bool

	// Progress is called back each time one injection point has been tested, to report scan progress live.
	Progress ProgressFunc
	// OnFinding is called back immediately each time a new result is registered, for immediate output
	// and the live-write.
	// index counts from 1.
	OnFinding func(f *model.Finding, index int)

	Stats Stats

	mu       sync.Mutex
	findings []*model.Finding
	seen     map[string]bool
	// domPattern counts how many times each "source -> sink" pattern has already been reported
	domPattern map[string]int

	// Prototype pollution is deduplicated per host.
	//
	// The polluting code is usually a site-wide shared script, so one report per host is enough.
	// The consequence of not deduplicating has been measured: on post.ch one shared header script,
	// across three hundred and seven pages, produced three hundred and seven findings with the same
	// root cause.
	ppMu    sync.Mutex
	ppHosts map[string]bool
}

// maxPerDOMPattern is how many times one and the same data-flow pattern is reported at most.
//
// A site's pages are often generated from one set of templates, so the same data flow recurs on
// dozens of pages. Measured on one site, over two hundred DOM results were reported, and after
// deduplication there were really only seven or eight distinct patterns.
// A few instances of each are enough to locate the problem; any more just drowns the report.
const maxPerDOMPattern = 4

// takeDOMPattern claims one occurrence of a data-flow pattern and returns whether it should still be recorded.
func (s *Scanner) takeDOMPattern(source, sink string) (bool, int) {
	// Drop the parameter name when merging: location.search:a and location.search:b
	// are backed by the same piece of code, and counting them separately would defeat the point of merging.
	kind := source
	if i := strings.IndexByte(kind, 58); i > 0 {
		kind = kind[:i]
	}
	key := kind + " -> " + sink

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.domPattern == nil {
		s.domPattern = map[string]int{}
	}
	s.domPattern[key]++
	return s.domPattern[key] <= maxPerDOMPattern, s.domPattern[key]
}

// DOMPatternSummary returns the tally of the data-flow patterns that were folded away.
func (s *Scanner) DOMPatternSummary() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.domPattern {
		if v > maxPerDOMPattern {
			out[k] = v
		}
	}
	return out
}

// New constructs the scanner. ver may be nil, in which case no browser verification is done.
func New(cfg *config.Config, cli *httpx.Client, ver Verifier) *Scanner {
	return &Scanner{
		cfg:     cfg,
		cli:     cli,
		ver:     ver,
		Log:     func(string, ...any) {},
		Verbose: func(string, ...any) {},
		seen:    map[string]bool{},
		guard:   newBlockGuard(),
	}
}

// Findings returns every vulnerability, deduplicated and sorted.
func (s *Scanner) Findings() []*model.Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]*model.Finding(nil), s.findings...)
	model.SortFindings(out)
	return out
}

// record registers one vulnerability, deduplicated by FindingKey.
func (s *Scanner) record(f *model.Finding) bool {
	key := f.FindingKey()

	s.mu.Lock()
	if s.seen[key] {
		s.mu.Unlock()
		return false
	}
	s.seen[key] = true
	f.ID = detect.RandToken(8)
	f.DetectedAt = time.Now()
	s.findings = append(s.findings, f)
	index := len(s.findings)
	cb := s.OnFinding
	s.mu.Unlock()

	// The callback has to run outside the lock. The live-write writes a file and fsyncs it, and
	// doing that while holding the lock would stall every concurrent detection goroutine together.
	if cb != nil {
		cb(f, index)
	}
	return true
}

// looksExecutable judges whether the position the token sits in really executes.
//
// This step is the key to keeping false positives down. "The payload text appears in the response"
// on its own says nothing at all; it has to be confirmed that it landed in a position that gets
// executed, such as an event handler or a bare JS code block.
func looksExecutable(c model.Context) bool {
	switch c {
	case model.CtxEventHandler, model.CtxScriptBlock, model.CtxScriptTmpl, model.CtxURLAttr:
		return true
	}
	return false
}

// ScanReflected tests every injection point for Reflected vulnerabilities concurrently.
func (s *Scanner) ScanReflected(ctx context.Context, points []*model.InjectionPoint) {
	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup

	for _, p := range points {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-sem }()
			s.scanPoint(ctx, p)
		}(p)
	}
	wg.Wait()
}

// scanPoint tests one injection point.
//
// The flow is "reconnoitre first, strike second": the first request sends a probe and asks in one go
// where the value lands and which characters survive; after that only payloads that theoretically
// must hold are sent. Most injection points are done in one or two requests.
func (s *Scanner) scanPoint(ctx context.Context, p *model.InjectionPoint) {
	ctx, rl := withRLMark(ctx)
	if !s.scanPointCore(ctx, p, rl) && rl.seen() {
		// A rate limited response was received while probing this injection point and no finding came
		// out of it: it was never really tested, and it must not quietly become
		// "no reflection / protection holds". A finding still becomes a finding.
		s.noteInconclusive(p.Base.URL)
	}
}

// scanPointCore is the body of scanPoint; it returns whether a finding came out.
func (s *Scanner) scanPointCore(ctx context.Context, p *model.InjectionPoint, rl *rlMark) bool {
	s.Stats.PointsTested.Add(1)

	pr := detect.NewProbe()
	resp, err := s.cli.Do(ctx, inject(p, pr.Value))
	if err != nil {
		return false
	}
	markRL(ctx, resp)
	if resp.Blocked {
		// The probe was blocked by the WAF. This injection point was in fact never tested, so it
		// must be recorded as "blocked" and not counted as "no reflection" just because the probe
		// cannot be found in the response.
		s.noteBlocked(p.Base.URL)
		return false
	}
	if !resp.IsHTML() {
		return false
	}
	survs := pr.Inspect(resp.Text())
	if len(survs) == 0 {
		return false // the parameter does not reflect, that is as far as it goes
	}
	s.Stats.PointsReflect.Add(1)

	exploitable := false
	for i := range survs {
		sv := &survs[i]
		if !sv.Complete {
			continue
		}
		cands := payload.SelectTier(sv.Context, sv.Quote, sv.TagName, sv, maxPayloadsPerPoint, payload.TierDirect)
		if len(cands) == 0 {
			continue // it reflects, but the characters needed are already encoded, it does not go through
		}
		exploitable = true

		found, blocked := s.tryCandidates(ctx, p, sv, cands)
		if found {
			return true
		}

		// When the plain form is blocked by the WAF on a signature, escalate to the evasion tier and
		// try one more round.
		//
		// Being blocked and being encoded are two different things: being encoded means the output
		// encoding was done right and it really does not go through; being blocked only means the
		// payload looks too much like an attack, while the injection point itself is open.
		// Giving up in that case amounts to recording a real vulnerability as "safe".
		if blocked > 0 {
			ev := payload.SelectTier(sv.Context, sv.Quote, sv.TagName, sv, maxPayloadsPerPoint, payload.TierEvasive)
			if len(ev) > 0 {
				s.Stats.Escalations.Add(1)
				if ok, _ := s.tryCandidates(ctx, p, sv, ev); ok {
					return true
				}
			}
		}
	}
	if !exploitable && !rl.seen() {
		// The parameter does reflect, but the output encoding was done right. This is protection
		// working as it should and must not be reported as a vulnerability.
		// (An injection point that received a rate limited response does not belong here: that kind
		// of reflection comes out of the rate limit error page and says nothing about whether the
		// application's encoding is right.)
		s.Stats.PointsProtect.Add(1)
	}
	return false
}

// tryCandidates tries the candidate payloads one after another and returns as soon as one matches.
//
// There are three gates in all, each of them there to stop one class of false positive:
//  1. the payload must appear in the response verbatim. Having been rewritten means some other
//     filtering is still at work.
//  2. the token must land in a syntactic position that executes, not merely "appear somewhere on
//     the page".
//  3. the headless browser actually loads it once, to confirm the script really ran.
//
// Passing the first two is recorded as probable; only passing all three is confirmed.
// Return values: whether it goes through, and how many were blocked by the WAF.
func (s *Scanner) tryCandidates(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival, cands []payload.Candidate) (bool, int) {
	blocked := 0
	for _, c := range cands {
		if ctx.Err() != nil {
			return false, blocked
		}
		req := inject(p, c.Value)
		s.Stats.PayloadsSent.Add(1)
		resp, err := s.cli.Do(ctx, req)
		if err != nil {
			continue
		}
		markRL(ctx, resp)
		if resp.Blocked {
			// The payload was blocked by the WAF on a signature. The injection point itself is open,
			// and a different form may well get through.
			blocked++
			s.noteBlocked(req.URL)
			continue
		}
		body := resp.Text()

		if !strings.Contains(body, c.Value) {
			continue
		}

		execCtx, evidence := findExecutable(body, c.Locator)
		if execCtx == model.CtxUnknown {
			continue
		}

		conf := model.ConfProbable
		// The payload is no longer required to be of the "fires automatically" kind. Once the page has
		// settled, the verifier dispatches a round of focus and mouseover events of its own and clicks
		// javascript: pseudo-protocol links, so a payload that only takes effect on interaction can be
		// confirmed just as well.
		if s.ver != nil {
			s.Stats.BrowserChecks.Add(1)
			if ok, verr := s.ver.ConfirmRequest(ctx, req, c.Token); verr == nil && ok {
				conf = model.ConfConfirmed
				s.Stats.BrowserConfirm.Add(1)
			}
		}

		f := &model.Finding{
			Kind:        model.KindReflected,
			Severity:    severityFor(model.KindReflected, conf),
			Confidence:  conf,
			URL:         effectiveURL(req),
			Method:      req.Method,
			Location:    p.Location,
			Param:       p.Name,
			Payload:     c.Value,
			Context:     sv.Context,
			Evidence:    evidence,
			Bypassed:    c.Tier == payload.TierEvasive,
			CURL:        httpx.CURL(req, s.cfg),
			Remediation: remediationFor(sv.Context),
		}
		if f.Bypassed {
			f.Remediation += " Also: the plain-form payload was blocked by the WAF, and an encoded variant got through instead." +
				" That shows the WAF really is working, yet it cannot stop a slightly rewritten payload, so it must not be taken as the fix for this vulnerability."
		}
		if s.record(f) {
			tag := ""
			if f.Bypassed {
				tag = " [WAF bypassed]"
			}
			s.Log("[%s] Reflected XSS%s %s parameter %s (%s, %s)",
				strings.ToUpper(string(conf)), tag, f.URL, p.Name, sv.Context, c.Name)
		}
		return true, blocked
	}
	return false, blocked
}

// effectiveURL returns the full URL the request actually visited, so it can be clicked straight from
// the report to reproduce.
func effectiveURL(r *model.Request) string {
	if r.BodyKind == model.BodyNone && len(r.Params) > 0 {
		if u, err := httpx.MergeQuery(r.URL, r.Params); err == nil {
			return u
		}
	}
	return r.URL
}

// severityFor gives the severity level from the vulnerability kind together with the confidence.
func severityFor(kind model.XSSKind, conf model.Confidence) model.Severity {
	switch kind {
	case model.KindStored:
		// Stored does not need the victim lured into clicking a link, so its reach is inherently larger
		if conf == model.ConfConfirmed {
			return model.SevCritical
		}
		return model.SevHigh
	case model.KindDOM, model.KindReflected:
		if conf == model.ConfConfirmed {
			return model.SevHigh
		}
		return model.SevMedium
	}
	return model.SevLow
}

// remediationFor gives concrete remediation advice for each reflection context.
// Saying "please escape it" in general terms is useless: different positions need completely
// different kinds of encoding.
func remediationFor(c model.Context) string {
	switch c {
	case model.CtxHTMLText, model.CtxRCDATA:
		return "HTML-entity-encode the output, covering at least the three characters < > &. Prefer the template engine's automatic escaping, and do not concatenate HTML by hand."
	case model.CtxAttrDouble, model.CtxAttrSingle:
		return "attribute values need HTML entity encoding that also covers the quote characters, and attribute values must always be wrapped in quotes."
	case model.CtxAttrUnquoted:
		return "attribute values must be wrapped in quotes. an unquoted attribute needs only one space to inject a new attribute, and no encoding can make up for it."
	case model.CtxAttrName, model.CtxTagName:
		return "tag names and attribute names must not be concatenated from user input. Take the value from a fixed allow-list instead."
	case model.CtxURLAttr:
		return "URL attributes need their protocol validated against an allow-list, allowing only http and https, and rejecting javascript: and data: explicitly."
	case model.CtxEventHandler:
		return "no user data belongs in an event handler attribute. Bind with addEventListener instead and pass data through data-* attributes."
	case model.CtxScriptString, model.CtxScriptTmpl:
		return "do not concatenate data into a JS string. Use JSON serialisation with nothing but HTML escaping turned off, or put it in a data-* attribute for the script to read. Note that escaping quotes alone is not enough, </script> can still close the script block early."
	case model.CtxScriptBlock:
		return "user input is executed as JavaScript code. It has to be changed into passing data instead; no filtering scheme is reliable in this position."
	case model.CtxScriptComment:
		return "user data in a script comment can escape with a newline or a comment-closing sequence. Please do not write user input into a comment."
	case model.CtxScriptData:
		return "the content of a data block is not executed, but </script> can still close it early and continue with HTML. HTML-escape the data written into the block, covering at least the < character; the reader need only parse it as JSON, and should not reconstruct it by string concatenation."
	case model.CtxScriptRegex:
		return "user input was concatenated into a regex literal. A single slash closes the regex and continues with an arbitrary statement, and the metacharacters concatenated in also change the matching behaviour. Use new RegExp with the input escaped instead, or simply keep user data out of regex construction altogether."
	case model.CtxStyleBlock:
		return "do not concatenate user input into a style block. Use CSS variables or preset class names instead."
	case model.CtxHTMLComment:
		return "user data in an HTML comment can escape with -->. Escape the comment content as well, or simply do not output it."
	}
	return "encode the output to match its context, and consider enabling Content-Security-Policy as defence in depth."
}
