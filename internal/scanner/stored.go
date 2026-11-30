package scanner

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// seedTag is the recognisable prefix of the seeded data.
// Stored detection inevitably writes data into the target system, so a fixed prefix is left behind and the client can search it out afterwards and clean it up completely.
const seedTag = "rscan"

// Methods that change server-side state. Only these methods can produce a stored vulnerability,
// and seeding a GET both pollutes data and wastes budget.
var mutatingMethods = map[string]bool{
	http.MethodPost:   true,
	http.MethodPut:    true,
	http.MethodPatch:  true,
	http.MethodDelete: false, // explicitly excluded: never write anything to a delete endpoint
}

// seed is one seeding record.
type seed struct {
	point *model.InjectionPoint
	probe *detect.Probe
}

// storedHit means a given seed was found on a given page.
type storedHit struct {
	seed    *seed
	pageURL string
	surv    detect.Survival
}

// ScanStored runs the two-stage detection for stored XSS.
//
// The first stage plants one seed carrying a unique marker into every write-type parameter; the
// second stage walks the site again and sees which seeds surfaced on other pages. The injection
// point and the trigger point being separate is exactly what sets stored apart from
// reflected, and the reason single-request detection cannot find it.
func (s *Scanner) ScanStored(ctx context.Context, points []*model.InjectionPoint, pages []string) {
	seeds := s.plantSeeds(ctx, points)
	if len(seeds) == 0 {
		return
	}
	s.Log("stored: seeded %d write-type parameters, now going back over %d pages", len(seeds), len(pages))

	hits := s.huntSeeds(ctx, seeds, pages)
	if len(hits) == 0 {
		s.Log("stored: no cross-page reflection found")
		return
	}
	s.Log("stored: found %d cross-page reflections, now confirming exploitability", len(hits))

	for i := range hits {
		if ctx.Err() != nil {
			return
		}
		s.confirmStored(ctx, &hits[i])
	}
}

// plantSeeds seeds every write-type parameter.
func (s *Scanner) plantSeeds(ctx context.Context, points []*model.InjectionPoint) []*seed {
	var (
		mu    sync.Mutex
		out   []*seed
		wg    sync.WaitGroup
		semCh = make(chan struct{}, s.cfg.Concurrency)
	)

	for _, p := range points {
		if !mutatingMethods[strings.ToUpper(p.Base.Method)] {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		semCh <- struct{}{}
		go func(p *model.InjectionPoint) {
			defer wg.Done()
			defer func() { <-semCh }()

			pr := detect.NewProbe()
			value := seedTag + "-" + pr.Value
			req := inject(p, value)
			resp, err := s.cli.Do(ctx, req)
			if err != nil {
				return
			}
			if resp.RateLimited {
				s.noteAuxInconclusive(req.URL) // seeding was rate limited, the seed most likely was not written
			}
			mu.Lock()
			out = append(out, &seed{point: p, probe: pr})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	return out
}

// huntSeeds walks the pages again and finds out which seeds surfaced on which pages.
func (s *Scanner) huntSeeds(ctx context.Context, seeds []*seed, pages []string) []storedHit {
	var (
		mu    sync.Mutex
		hits  []storedHit
		wg    sync.WaitGroup
		semCh = make(chan struct{}, s.cfg.Concurrency)
	)

	for _, pg := range pages {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		semCh <- struct{}{}
		go func(pageURL string) {
			defer wg.Done()
			defer func() { <-semCh }()

			resp, err := s.cli.Do(ctx, &model.Request{
				Method:   http.MethodGet,
				URL:      pageURL,
				Headers:  http.Header{},
				BodyKind: model.BodyNone,
			})
			if err == nil && resp.RateLimited {
				s.noteAuxInconclusive(pageURL) // the check-back on this page did not go through, this is not "no seed on the page"
			}
			if err != nil || !resp.IsHTML() {
				return
			}
			if resp.Blocked {
				s.noteBlocked(pageURL)
				return
			}
			body := resp.Text()
			// first a cheap substring check for whether the whole page carries any trace of seeding at all; if not, skip comparing every seed
			if !strings.Contains(body, seedTag) {
				return
			}
			for _, sd := range seeds {
				for _, sv := range sd.probe.Inspect(body) {
					if !sv.Complete {
						continue
					}
					mu.Lock()
					hits = append(hits, storedHit{seed: sd, pageURL: resp.URL, surv: sv})
					mu.Unlock()
					break // one record per seed per page is enough
				}
			}
		}(pg)
	}
	wg.Wait()
	return hits
}

// confirmStored confirms exploitability for one cross-page reflection.
func (s *Scanner) confirmStored(ctx context.Context, h *storedHit) {
	if !payload.Feasible(h.surv.Context, h.surv.Quote, &h.surv) {
		// The content really was stored, but the display page applied correct output encoding.
		// This means the protection holds, not a vulnerability.
		s.Stats.PointsProtect.Add(1)
		return
	}

	// In recon mode this is as far as it goes: the planted probe has already proved that the data
	// is stored and is rendered verbatim on another page, so the conditions for stored are all
	// met and there is no need to send another attack payload.
	if s.Mode == ModeRecon {
		s.recordStoredRecon(h)
		return
	}

	cands := payload.Select(h.surv.Context, h.surv.Quote, h.surv.TagName, &h.surv, maxPayloadsPerPoint)
	if len(cands) == 0 {
		s.Stats.PointsProtect.Add(1)
		return
	}

	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}

		// overwrite the probe planted earlier with a real payload
		writeReq := inject(h.seed.point, c.Value)
		s.Stats.PayloadsSent.Add(1)
		wresp, err := s.cli.Do(ctx, writeReq)
		if err != nil {
			continue
		}
		if wresp.RateLimited {
			s.noteAuxInconclusive(writeReq.URL)
		}

		resp, err := s.cli.Do(ctx, &model.Request{
			Method:   http.MethodGet,
			URL:      h.pageURL,
			Headers:  http.Header{},
			BodyKind: model.BodyNone,
		})
		if err != nil {
			continue
		}
		if resp.RateLimited {
			s.noteAuxInconclusive(h.pageURL)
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
		// The payload is no longer required to be of the "fires automatically" kind. Once the page
		// has settled, the verifier dispatches a round of focus and mouseover events of its own
		// and clicks javascript: pseudo-protocol links, so a payload that only takes effect on
		// interaction can be confirmed just as well.
		if s.ver != nil {
			s.Stats.BrowserChecks.Add(1)
			if ok, verr := s.ver.ConfirmURL(ctx, h.pageURL, c.Token); verr == nil && ok {
				conf = model.ConfConfirmed
				s.Stats.BrowserConfirm.Add(1)
			}
		}

		p := h.seed.point
		f := &model.Finding{
			Kind:        model.KindStored,
			Severity:    severityFor(model.KindStored, conf),
			Confidence:  conf,
			URL:         effectiveURL(writeReq),
			Method:      writeReq.Method,
			Location:    p.Location,
			Param:       p.Name,
			Payload:     c.Value,
			Context:     h.surv.Context,
			Evidence:    evidence,
			TriggerURL:  h.pageURL,
			CURL:        httpx.CURL(writeReq, s.cfg),
			Remediation: remediationFor(h.surv.Context) + " The output encoding for a stored vulnerability must be done at the display stage; filtering only on write cannot cover historical data.",
		}
		if s.record(f) {
			s.Log("[%s] stored XSS written to %s parameter %s, triggers at %s",
				strings.ToUpper(string(conf)), f.URL, p.Name, h.pageURL)
		}
		return
	}
}

// findExecutable locates the token in the response and returns the first context that will
// execute, together with the evidence snippet.
func findExecutable(body, token string) (model.Context, string) {
	for _, r := range detect.Analyze(body, detect.FindAll(body, token)) {
		if looksExecutable(r.Context) {
			return r.Context, r.Snippet
		}
	}
	return model.CtxUnknown, ""
}

// recordStoredRecon records one stored recon verdict without sending any attack payload.
func (s *Scanner) recordStoredRecon(h *storedHit) {
	p := h.seed.point
	sv := &h.surv
	direct := payload.FeasibleTier(sv.Context, sv.Quote, sv, payload.TierDirect)

	// Stored does not need the victim to be lured into clicking a link: anyone who visits the
	// display page is hit, so even when it is only "confirmed injectable" the severity has to be
	// one notch above reflected.
	sev := model.SevHigh
	if !direct {
		sev = model.SevMedium
	}

	f := &model.Finding{
		Kind:        model.KindStored,
		Severity:    sev,
		Confidence:  model.ConfInjectable,
		URL:         effectiveURL(p.Base),
		Method:      p.Base.Method,
		Location:    p.Location,
		Param:       p.Name,
		Context:     sv.Context,
		Evidence:    sv.Snippet,
		Kept:        sv.KeptString(),
		Filtered:    sv.FilteredString(),
		Reflections: 1,
		Suggested:   payload.Suggest(sv.Context, sv.Quote, sv.TagName, sv, 4),
		TriggerURL:  h.pageURL,
		CURL:        httpx.CURL(inject(p, "fill in the payload here"), s.cfg),
		Remediation: remediationFor(sv.Context) + " The output encoding for a stored vulnerability must be done at the display stage; filtering only on write cannot cover historical data.",
	}
	s.record(f)
}
