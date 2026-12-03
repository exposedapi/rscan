package scanner

import (
	"context"
	"fmt"
	"sort"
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
	// unexamined means reflection sites still worth probing were left unprobed because the
	// per-point sequence budget ran out, so "there is no way through" was never established for
	// all of them.
	//
	// It is kept apart from partial for the same reason partial is kept apart from "encoded":
	// filing it under "the protection did its job" would be a safety verdict about sites nobody
	// looked at. The reason differs from partial's, though -- the probe came back whole, the
	// asking simply stopped -- so it says so in its own words and only shares the total.
	unexamined bool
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
	case r.unexamined:
		return fmt.Sprintf("reflected, and not every site could be checked within the probe budget (%d sites)", r.reflected)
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
	cands := rankSurvivals(survs)
	if len(cands) == 0 {
		// The full probe did not establish "exploitable". First tell the two cases apart:
		// the probe was truncated (we did not see clearly) or the characters really were
		// encoded (the protection did its job).
		// For the former, ask the missing characters again with grouped short probes
		// before judging -- a length limit on a parameter is far too common on real
		// sites, and without the follow-up a whole batch of injection points that should
		// have been reported is thrown away as "protection holds".
		if cand := mostPromising(survs); cand != nil && !cand.Complete {
			if s.fillWithShortProbes(ctx, p, survs, cand) {
				s.Stats.ShortProbes.Add(1)
			}
			if payload.Feasible(cand.Context, cand.Quote, cand) {
				cands = append(cands, cand)
			} else if len(unresolvedChars(cand)) > 0 {
				out.partial = true
			}
		}
	}
	best, unasked := s.settleCandidate(ctx, p, survs, cands)
	out.unexamined = unasked
	if best != nil {
		out.feasible = true
		s.recordRecon(p, req, best, len(survs))
	} else {
		// Reflections with no way through need their details kept too.
		//
		// Writing only "reflected but encoded" in the report is not enough -- one scan of
		// a real site can turn up several hundred reflections like that, and without
		// knowing which context each of them landed in and what each character was turned
		// into, there is no way to judge whether the protection really did its job or
		// whether we are missing some exploitation path.
		// It goes down the Verbose channel so it does not disturb normal output.
		//
		// The sites named are the ones the walk actually condemned: those carrying a sequence
		// refusal measured at themselves. This used to name mostPromising(survs) instead, which
		// ranks on the context alone and over every reflection rather than the exploitable ones,
		// so the site printed was often not the site measured -- its blocked-sequence list came
		// out empty while the refusal that decided the verdict was never shown. That line is how
		// the multi-reflection false negative was spotted from the outside, so it has to describe
		// the reflection the verdict came from. It falls back to mostPromising when no sequence
		// was refused anywhere, which is the ordinary "the characters are simply encoded" case.
		named := 0
		for _, sv := range cands {
			if len(sv.BlockedSeqs()) == 0 {
				continue
			}
			s.noteNoWayThrough(p, sv)
			named++
		}
		if named == 0 {
			if cand := mostPromising(survs); cand != nil {
				s.noteNoWayThrough(p, cand)
			}
		}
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
	case out.partial, out.unexamined:
		// Either the probe did not come back in full, so some characters still have no
		// verdict, or sites that were still worth probing were left unasked when the
		// per-point sequence budget ran out. Neither is "protection holds"; only a
		// separate count lets the report state clearly "how many we did not see".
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

// noteNoWayThrough writes one reflection site's details down the Verbose channel, including what
// each character came back as and which sequences were refused at that site.
func (s *Scanner) noteNoWayThrough(p *model.InjectionPoint, sv *detect.Survival) {
	blocked := ""
	if bs := sv.BlockedSeqs(); len(bs) > 0 {
		blocked = "  blocked sequences: " + strings.Join(bs, ", ")
	}
	s.Verbose("  [no way through] %s %s  context=%s  kept=%q  filtered: %s%s",
		p.Base.Method, shortURL(effectiveURL(p.Base)), sv.Context,
		sv.KeptString(), sv.FilteredString(), blocked)
}

// maxSeqProbesPerPoint caps how many sequence-confirming attempts one injection point may cost.
//
// Each one is a request. Before the ranking preferred sites that need nothing confirmed, there was
// only ever one, because there was only ever one candidate; now the ranking puts the sites that
// need no confirmation first, so the second attempt is reached only when every site worth
// reporting rests on a sequence and the first bet was lost. Two is enough to tell "this one string
// is filtered here" from "the server strips these strings everywhere": after two sites have
// refused, a third is unlikely to answer differently, and the budget matters more.
const maxSeqProbesPerPoint = 2

// settleCandidate decides which reflection site the report should speak about.
//
// If the verdict at a site rests entirely on one particular string of characters, that string is
// first confirmed to pass through verbatim.
//
// Character-by-character probing cannot see this: the probe inserts a delimiter between every
// character, so those characters never appear adjacent, while the protection is perfectly free to
// watch only for the adjacent string. The OpenerRedirect on cafe.example.com measured exactly like
// that -- < > / each survived one by one, but the server blocks </script specifically, and turns <
// into &lt; the moment it appears. The only way out there was precisely </script>, so that "High"
// could not in fact be exploited.
//
// The neutralising forms differ completely from site to site, too: for the same </script, one
// portal's community site turns it into &lt;/script, the sm parameter on its search site into
// </script, and dtm_source on the same site into <\/script. The last of those is especially sneaky
// -- < and / each survive when probed on their own, and only joined up does a backslash get
// inserted. Tag names are the same: one and the same site blocks <img yet lets <svg through. So the
// only option is to ask one at a time.
//
// What is new here is what happens when the answer is no. A sequence being filtered cuts off the
// way out of ONE reflection site; it says nothing about the others. This used to drop the whole
// injection point, which is how a parameter reflected five times in one page -- two of those times
// directly exploitable -- was reported as properly escaped: the leader's bet was lost and nobody
// asked the rest. Now the ranking is walked, and a site is only given up on once the sequence it
// needs has actually been refused at that site.
// The second return value says the walk ran out of budget with sites still worth asking about.
// The caller has to keep that apart from "every site was asked and refused": the two look the
// same from here -- no site settled -- and only one of them is a statement about the protection.
func (s *Scanner) settleCandidate(ctx context.Context, p *model.InjectionPoint, survs []detect.Survival, cands []*detect.Survival) (*detect.Survival, bool) {
	spent, unasked := 0, false
	for _, sv := range cands {
		seqs := needsSeqChecks(sv)
		if len(seqs) == 0 {
			return sv, false // nothing rests on an unconfirmed string, so there is nothing to ask
		}
		if spent >= maxSeqProbesPerPoint {
			// No budget left to settle this one. A site further down that needs nothing
			// confirmed is still free, so keep walking rather than stopping here -- but
			// remember that this one was never asked, so that nothing downstream reads the
			// silence as a clean bill of health.
			unasked = true
			continue
		}
		s.confirmSeqs(ctx, p, survs, sv, seqs)
		spent++
		if payload.Feasible(sv.Context, sv.Quote, sv) {
			return sv, false
		}
		// The sequence did not pass through at this site and the way out there is cut off. The
		// next site is a different place with its own escaping, so it gets its own turn.
	}
	return nil, unasked
}

// survivalScore rates a reflection site; the lower the number, the more worth reporting.
//
// The context sets the order of magnitude, and the two refinements inside it are deliberately
// worth less than one rank step: they add up to 7 at most against a step of 10, so neither can
// ever promote a site past a context that is genuinely closer to code execution. Among sites that
// were previously scored exactly the same, they decide; anything the old scoring already put in
// order stays in that order.
func survivalScore(sv *detect.Survival) int {
	score := contextRank(sv.Context) * 10
	// one that works in the direct form is more worth reporting than one that only
	// works by encoding its way around
	if !payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect) {
		score += 5
	}
	// A site exploitable on what has already been measured outranks one that still rests on a
	// sequence nobody has asked about yet.
	//
	// This is the half of the reported false negative that the anchor fix does not cover. One
	// parameter came back in two JS strings: the first with its quote escaped, so the only way out
	// was </script><svg onload=...; the second with nothing escaped at all, where closing the
	// quote is enough. Both are CtxScriptString and both work in the direct form, so both scored
	// 10, and the tie went to whichever came first in the page -- the one whose exploitability was
	// still a bet. Lose that bet and the whole injection point was dropped, the free one along
	// with it. Preferring the site that needs nothing confirmed costs no request, reports the
	// stronger finding, and leaves the bet to be taken only when there is nothing better.
	if !seqFree(sv) {
		score += 2
	}
	return score
}

// rankSurvivals returns every exploitable reflection site, the most worth reporting first.
//
// All of them, not just the winner: a sequence check can still knock the leader out, and when it
// does the point is not safe, it is exploitable at the next site down. Returning the whole ranking
// is what lets the caller go on to the next one instead of discarding the parameter.
func rankSurvivals(survs []detect.Survival) []*detect.Survival {
	var out []*detect.Survival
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
		out = append(out, sv)
	}
	// The score is worked out once per site rather than inside the comparison. Both halves of it
	// walk the whole template table, and seqFree builds a map as it goes, so letting the sort call
	// it O(n log n) times would be paying for the same answer over and over.
	score := make(map[*detect.Survival]int, len(out))
	for _, sv := range out {
		score[sv] = survivalScore(sv)
	}
	// A stable sort, so that document order stays the tie-break of last resort and two runs
	// against the same page report the same site.
	sort.SliceStable(out, func(i, j int) bool {
		return score[out[i]] < score[out[j]]
	})
	return out
}

// bestSurvival picks the easiest to exploit out of several reflection sites.
func bestSurvival(survs []detect.Survival) *detect.Survival {
	if c := rankSurvivals(survs); len(c) > 0 {
		return c[0]
	}
	return nil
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
