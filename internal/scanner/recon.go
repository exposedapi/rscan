package scanner

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// Mode is the scanner's operating mode.
type Mode int

const (
	// ModeRecon is the default mode: it only confirms injection points with harmless
	// probes, and sends no attack payload at all.
	//
	// The probe is made of random letters and a set of special characters, and contains no
	// keyword such as alert, script or onerror, so it almost never trips a WAF signature
	// rule. It can establish two things: the syntactic position the parameter is reflected
	// in, and which special characters survived verbatim. With those two, "can it be
	// injected" is already settled.
	//
	// The real attack payloads are left to the human. The moment the scanner sends a
	// request carrying alert of its own accord, the signature is exposed: at best this
	// request is blocked, at worst the whole source IP gets a tightened policy, so that
	// even reconnaissance becomes impossible afterwards, and the chance to tune a bypass
	// by hand is lost along with it. Bypasses depend heavily on the specific situation,
	// and a human is far more efficient than enumerating variants.
	ModeRecon Mode = iota

	// ModeConfirm goes beyond reconnaissance and keeps sending payloads, verifying
	// execution with the browser.
	// Suitable for your own test environment, or when the target is already confirmed to
	// have no WAF.
	ModeConfirm
)

// Event is one scan-progress event.
type Event struct {
	Stage  string // stage name
	Done   int    // number completed
	Total  int    // total
	Method string
	URL    string
	Param  string
	Result string // the verdict summary for this item
}

// ProgressFunc is the progress callback.
type ProgressFunc func(Event)

// reconResult is the reconnaissance verdict for a single injection point.
type reconResult struct {
	reflected int
	feasible  bool
	blocked   bool
	// partial means the probe did not come back in full, so for some characters there is
	// still no verdict.
	//
	// This must be recorded separately from "the protection did its job". The consequence
	// of mixing the two has been measured: across five bounty targets all 684 reflections
	// were classed as "encoded" and the report gave 0 findings, while a sizeable part of
	// them were in fact just parameters with a length limit that truncated the probe.
	partial bool
	// rateLimited means the probing of this injection point received a rate limited
	// response (HTTP 429, or a 503 carrying Retry-After) and still did not establish
	// "injectable": the verdict is "inconclusive", not "no reflection" and not
	// "protection holds".
	// It is orthogonal to blocked: a short, title-less 429 is still judged blocked (the
	// stop-loss counter is still fed), this only rewrites the wording of the verdict.
	rateLimited bool
}

// ScanRecon reconnoitres every injection point. It sends probes only, never an attack payload.
func (s *Scanner) ScanRecon(ctx context.Context, points []*model.InjectionPoint) {
	ch := make(chan *model.InjectionPoint, len(points))
	for _, p := range points {
		ch <- p
	}
	close(ch)
	s.scanReconChan(ctx, ch, len(points))
}

// ScanReconStream tests as it receives: it keeps taking injection points off the channel
// and tests each one as it arrives.
//
// Crawling a large site takes from a few minutes to a few tens of minutes, and if testing
// only begins once the whole crawl is done, the user gets no result at all during that
// time. Feeding injection points in as soon as they are found makes vulnerabilities appear
// much earlier, and stopping half way still leaves something in the bag.
//
// The pressure on the target does not change: the rate, the request budget and the
// in-flight concurrency are all managed by the same HTTP client, so they do not double
// just because one more stage is running.
//
// The total is unknown before the crawl ends, so Total in the progress events is passed as
// 0 and the presentation layer shows it as a question mark.
func (s *Scanner) ScanReconStream(ctx context.Context, in <-chan *model.InjectionPoint) {
	s.scanReconChan(ctx, in, 0)
}

// scanReconChan is the implementation shared by both entry points. A total of 0 means the
// total is unknown.
func (s *Scanner) scanReconChan(ctx context.Context, in <-chan *model.InjectionPoint, total int) {
	var done int
	var mu sync.Mutex

	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup

	for p := range in {
		if ctx.Err() != nil {
			// On cancellation the channel still has to be drained, or the producing end
			// gets stuck writing and never comes back.
			for range in {
			}
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-sem }()

			res := s.probePoint(ctx, p)

			mu.Lock()
			done++
			n := done
			mu.Unlock()

			if s.Progress != nil {
				s.Progress(Event{
					Stage: "recon", Done: n, Total: total,
					Method: p.Base.Method, URL: shortURL(p.Base.URL),
					Param: p.Label(), Result: describeRecon(res),
				})
			}
		}(p)
	}
	wg.Wait()
}

func describeRecon(r reconResult) string {
	switch {
	case r.rateLimited:
		return resultRateLimited
	case r.blocked:
		return "blocked by the WAF"
	case r.reflected == 0:
		return "no reflection"
	case r.feasible:
		return fmt.Sprintf("injectable (reflected at %d sites)", r.reflected)
	case r.partial:
		return fmt.Sprintf("reflected, but the probe did not come back in full (%d sites)", r.reflected)
	default:
		return fmt.Sprintf("reflected but encoded (%d sites)", r.reflected)
	}
}

// shortURL clips a URL so it fits on a single terminal line.
func shortURL(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	if len(u) <= 58 {
		return u
	}
	return u[:30] + "..." + u[len(u)-25:]
}

// probePoint tries one injection point with a harmless probe.
//
// Only one request is sent in all, its content random letters plus a set of special
// characters, with no attack signature whatsoever. When it comes back, two things are
// known at once: the syntactic position of the reflection, and which characters survived
// verbatim. Once those two are settled, "can it be injected" already has an answer; there
// is no need to send an attack payload to prove it.
func (s *Scanner) probePoint(ctx context.Context, p *model.InjectionPoint) reconResult {
	ctx, rl := withRLMark(ctx)
	out := s.probePointCore(ctx, p, rl)
	switch {
	case !rl.seen():
	case !out.feasible:
		// The probing (the main probe, a short-probe follow-up or a sequence confirmation)
		// received a rate limited response and still did not establish "injectable": this
		// point was never really tested, so record it as inconclusive; it must not turn
		// into "no reflection" or "protection holds".
		out.rateLimited = true
		s.noteInconclusive(p.Base.URL)
	default:
		// A point that has already established "injectable" is still a finding; just
		// mention that one of its follow-up steps was rate limited, and give the verdict
		// from the information already obtained.
		s.Verbose("  [rate limited] %s %s received rate limited responses while probing, but injectable was already established, the verdict stands", p.Base.Method, shortURL(effectiveURL(p.Base)))
	}
	return out
}

// probePointCore is the body of probePoint; rl records whether a rate limited response was
// received during the probing.
func (s *Scanner) probePointCore(ctx context.Context, p *model.InjectionPoint, rl *rlMark) reconResult {
	var out reconResult
	// This host has already been blocked wholesale; sending more is just spinning.
	if s.guard != nil && s.guard.isDown(p.Base.URL) {
		out.blocked = true
		return out
	}
	s.Stats.PointsTested.Add(1)

	pr := detect.NewProbe()
	req := inject(p, pr.Value)
	resp, err := s.cli.Do(ctx, req)
	if err != nil {
		return out
	}
	markRL(ctx, resp)
	if resp.Blocked {
		// Even the harmless probe was blocked, which means this injection point was never
		// tested at all. It must be recorded as "blocked" and not as "no reflection", or
		// the report hands out a false verdict of safety.
		out.blocked = true
		s.noteBlocked(req.URL)
		return out
	}
	if s.guard != nil {
		s.guard.ok(req.URL) // a normal response, the consecutive-block counter resets to zero
	}
	if !resp.IsHTML() {
		return out
	}

	survs := pr.Inspect(resp.Text())
	out.reflected = len(survs)
	if len(survs) == 0 {
		return out
	}
	s.Stats.PointsReflect.Add(1)

	// One parameter may land in several positions at once. Report the one that is easiest
	// to exploit rather than the first one met -- when the same value appears both in an
	// href attribute and in a JS string, the latter is far easier to exploit, and
	// reporting the former makes people underestimate the risk.
	best := bestSurvival(survs)
	if best == nil {
		// The full probe did not establish "exploitable". First tell the two cases apart:
		// the probe was truncated (we did not see clearly) or the characters really were
		// encoded (the protection did its job).
		// For the former, ask the missing characters again with grouped short probes
		// before judging -- a length limit on a parameter is far too common on real
		// sites, and without the follow-up a whole batch of injection points that should
		// have been reported is thrown away as "protection holds".
		if cand := mostPromising(survs); cand != nil && !cand.Complete {
			if s.fillWithShortProbes(ctx, p, cand) {
				s.Stats.ShortProbes.Add(1)
			}
			if payload.Feasible(cand.Context, cand.Quote, cand) {
				best = cand
			} else if len(unresolvedChars(cand)) > 0 {
				out.partial = true
			}
		}
	}
	if best != nil {
		// If the verdict rests entirely on one particular string of characters, first
		// confirm that string really can pass through verbatim.
		//
		// Character-by-character probing cannot see this: the probe inserts a delimiter
		// between every character, so those characters never appear adjacent, while the
		// protection is perfectly free to watch only for the adjacent string.
		// The OpenerRedirect on cafe.example.com measured exactly like that -- < > / each
		// survived one by one, but the server blocks </script specifically, and turns <
		// into &lt; the moment it appears. The only way out there was precisely
		// </script>, so that "High" could not in fact be exploited.
		//
		// The neutralising forms differ completely from site to site, too: for the same
		// </script, one portal's community site turns it into &lt;/script, the sm
		// parameter on its search site into </script, and dtm_source on the same site
		// into <\/script. The last of those is especially sneaky -- < and / each survive
		// when probed on their own, and only joined up does a backslash get inserted.
		// Tag names are the same: one and the same site blocks <img yet lets <svg
		// through. So the only option is to ask one at a time.
		if seqs := needsSeqChecks(best); len(seqs) > 0 {
			s.confirmSeqs(ctx, p, best, seqs)
			if !payload.Feasible(best.Context, best.Quote, best) {
				// The sequence did not pass through, the way out is cut off. Fall back and
				// handle it as "reflected but no way through".
				best = nil
			}
		}
	}
	if best != nil {
		out.feasible = true
		s.recordRecon(p, req, best, len(survs))
	} else if cand := mostPromising(survs); cand != nil {
		// Reflections with no way through need their details kept too.
		//
		// Writing only "reflected but encoded" in the report is not enough -- one scan of
		// a real site can turn up several hundred reflections like that, and without
		// knowing which context each of them landed in and what each character was turned
		// into, there is no way to judge whether the protection really did its job or
		// whether we are missing some exploitation path.
		// It goes down the Verbose channel so it does not disturb normal output.
		blocked := ""
		if bs := cand.BlockedSeqs(); len(bs) > 0 {
			blocked = "  blocked sequences: " + strings.Join(bs, ", ")
		}
		s.Verbose("  [no way through] %s %s  context=%s  kept=%q  filtered: %s%s",
			p.Base.Method, shortURL(effectiveURL(p.Base)), cand.Context,
			cand.KeptString(), cand.FilteredString(), blocked)
	}
	// The verdict is filed away for the later combo analysis to reuse.
	//
	// The key point is that the "not exploitable" ones must be kept too: parameter a left
	// with only <, parameter b left with only >, neither of them exploitable on its own,
	// are exactly the raw material of a combination vulnerability. The context used here
	// must also be the one obtained by "probing separately" -- when several probes are
	// sent at once, the < in the earlier probe skews the lexer state, and the later
	// parameter is then wrongly judged to land inside a tag.
	if best == nil {
		for i := range survs {
			if survs[i].Complete {
				best = &survs[i]
				break
			}
		}
	}
	if best != nil {
		s.keepRecon(p, best, out.feasible)
	}
	switch {
	case out.feasible:
	case rl.seen():
		// A rate limited response was received: the "did not come back in full / the
		// characters were encoded" here comes from the rate limit error page or from a
		// follow-up that never got asked, so it says nothing about whether the protection
		// did its job. It counts neither as "protection holds" nor as "did not come back
		// in full"; probePoint records it as inconclusive.
	case out.partial:
		// The probe did not come back in full, and some characters still have no verdict.
		// This is not "protection holds"; only a separate count lets the report state
		// clearly "how many we did not see".
		s.Stats.PointsPartial.Add(1)
	default:
		// Everything that needed asking was asked, and the required characters really are
		// encoded. This is what the protection having done its job looks like.
		s.Stats.PointsProtect.Add(1)
	}
	return out
}

// contextRank ranks contexts by priority; the smaller the number, the easier to exploit.
//
// The ranking is based on "how many steps it is from here to code execution":
// bare JS and an event handler are code in themselves; a JS string is only one closing
// quote away; HTML text and attributes need a new tag or a new attribute introduced; a URL
// attribute is held back by both protocol validation and a user click, and is the hardest.
func contextRank(c model.Context) int {
	switch c {
	case model.CtxScriptBlock, model.CtxEventHandler:
		return 0
	case model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptComment,
		model.CtxScriptRegex:
		return 1
	case model.CtxHTMLText, model.CtxTagName, model.CtxAttrName:
		return 2
	case model.CtxAttrUnquoted:
		return 3
	case model.CtxAttrDouble, model.CtxAttrSingle:
		return 4
	case model.CtxRCDATA, model.CtxHTMLComment, model.CtxStyleBlock, model.CtxScriptData:
		// A data block is like the other RCDATA regions: the content does not execute, so
		// the host tag has to be closed before exploitation is even on the table.
		return 5
	case model.CtxURLAttr:
		return 6
	}
	return 9
}

// bestSurvival picks the easiest to exploit out of several reflection sites.
func bestSurvival(survs []detect.Survival) *detect.Survival {
	var best *detect.Survival
	bestScore := 1 << 30

	for i := range survs {
		sv := &survs[i]
		// No longer skipped just because "the probe did not come back in full".
		//
		// Inspect locates character by character and only records a verdict once it finds
		// the next delimiter, so the verdicts for the characters before the truncation
		// point are entirely trustworthy. And Survival.Allows returns false for any
		// character with no verdict, so the judgement itself is still conservative -- it
		// never claims exploitable out of thin air.
		//
		// This used to be a veto on !sv.Complete, which mixed "we did not see clearly"
		// and "the protection did its job" into one and the same thing. Measured across
		// five bounty targets, all 684 reflections were classed as the latter and 0 items
		// came out.
		if !payload.Feasible(sv.Context, sv.Quote, sv) {
			continue
		}
		score := contextRank(sv.Context) * 10
		// one that works in the direct form is more worth reporting than one that only
		// works by encoding its way around
		if !payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect) {
			score += 5
		}
		if score < bestScore {
			bestScore, best = score, sv
		}
	}
	return best
}

// recordRecon records one reconnaissance verdict.
func (s *Scanner) recordRecon(p *model.InjectionPoint, req *model.Request, sv *detect.Survival, reflections int) {
	// Working in the direct form means there is essentially no filtering here; only the
	// bypass form working means filtering exists but is not thorough. The severity and the
	// focus of the fix differ between the two.
	direct := payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect)
	sev := model.SevMedium
	if direct {
		sev = model.SevHigh
	}

	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   sev,
		Confidence: model.ConfInjectable,
		// URL holds the clean address with the parameter at its original value; the probe
		// address goes separately in ProbeURL.
		// The probe string is over two hundred characters, and is completely unreadable
		// on a title line.
		URL:         effectiveURL(p.Base),
		Method:      req.Method,
		Location:    p.Location,
		Param:       p.Label(),
		Context:     sv.Context,
		Evidence:    sv.Snippet,
		Kept:        sv.KeptString(),
		Filtered:    sv.FilteredString(),
		Reflections: reflections,
		Suggested:   payload.Suggest(sv.Context, sv.Quote, sv.TagName, sv, 4),
		ProbeURL:    effectiveURL(req),
		CURL:        httpx.CURL(req, s.cfg),
		Remediation: remediationFor(sv.Context),
	}
	if !direct {
		f.Remediation += " Caution: the characters the direct form needs are already filtered, but an encoded variant can still get around it, so the filtering is not thorough."
	}

	// No log line here any more: the progress lines have already reported each result one
	// by one, and printing it again would only flood the terminal; the probe URL is also
	// long and takes more effort to read. The details all go into the report.
	s.record(f)
}

// reconInfo is the verdict left behind by the per-parameter reconnaissance, for the combo
// analysis to reuse.
type reconInfo struct {
	sv       *detect.Survival
	feasible bool
}

// BlockedSeqs returns the structural fragments that were blocked at this reflection site,
// along with the form they actually came back in.
//
// The report relies on it to explain "why there is no way through". Saying only that there
// is no way through leaves the reader stranded -- knowing whether the other side turned
// </script into &lt;/script or into <\/script is what tells you where to try next.
func (i *reconInfo) BlockedSeqs() []string {
	if i == nil || i.sv == nil {
		return nil
	}
	return i.sv.BlockedSeqs()
}

// keepRecon records the verdict from probing one injection point on its own.
func (s *Scanner) keepRecon(p *model.InjectionPoint, sv *detect.Survival, feasible bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recon == nil {
		s.recon = map[string]*reconInfo{}
		s.reconPoints = map[string]*model.InjectionPoint{}
	}
	s.recon[p.ID()] = &reconInfo{sv: sv, feasible: feasible}
	s.reconPoints[p.ID()] = p
}

// reconFor fetches back the reconnaissance verdict for an injection point, or nil if there
// is none.
func (s *Scanner) reconFor(p *model.InjectionPoint) *reconInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recon[p.ID()]
}
