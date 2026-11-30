package scanner

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// maxComboParams limits how many parameters one combo probe stuffs in at the same time.
//
// Too many parameters swell the URL to several thousand characters, which quite a few servers and CDNs refuse outright,
// and the reflections that really can be joined together almost all come from the few adjacent values inside one and the same template.
const maxComboParams = 8

// maxComboGap is the greatest number of characters allowed between the two reflections.
//
// Combined exploitation requires the two pieces to join into one continuous payload, and the more original text sits between them the less realistic it gets.
// It is set at two hundred because real templates often insert a short piece of fixed copy between two values.
const maxComboGap = 200

// ScanMultiParam finds the injection points that can only be exploited by combining two parameters.
//
// Testing one parameter at a time cannot see this class of vulnerability: parameter a keeps only the left angle bracket, parameter b keeps only the right one,
// and looked at on their own both are classified as "protection holds" -- yet as soon as the two reflections sit next to each other the payload can be split in two,
// sent in separately, and joined on the page into one complete payload. Printing several parameters in adjacent positions from one template
// is a very common way to write it, and a scanner that tests parameter by parameter finds not a single one of them.
//
// This round is only responsible for deciding "whether the two reflections are adjacent". The context and the character survival are always reused from
// the per-parameter recon's conclusion -- when several character probes are sent at the same time, the left angle bracket in the earlier probe skews the HTML
// lexical state and the later parameter is misjudged as landing inside a tag. We stepped on that once. So the probe here
// is purely alphanumeric and contains no character that could affect parsing.
func (s *Scanner) ScanMultiParam(ctx context.Context, points []*model.InjectionPoint) {
	groups := s.groupForCombo(points)
	if len(groups) == 0 {
		return
	}
	s.Log("checking multi-parameter combination injection, %d endpoints in all...", len(groups))

	var wg sync.WaitGroup
	sem := make(chan struct{}, s.cfg.Concurrency)
	var mu sync.Mutex
	done := 0

	for _, g := range groups {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(g []*model.InjectionPoint) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			found := s.probeCombo(ctx, g)

			mu.Lock()
			done++
			n := done
			mu.Unlock()

			if s.Progress != nil {
				result := "not adjacent"
				if found {
					result = "combinable injection point"
				}
				s.Progress(Event{
					Stage: "combo", Done: n, Total: len(groups),
					Method: g[0].Base.Method, URL: shortURL(g[0].Base.URL),
					Param: comboNames(g), Result: result,
				})
			}
		}(g)
	}
	wg.Wait()
}

// groupForCombo gathers the injection points by endpoint, keeping only those worth a combination analysis.
//
// The condition for selection is "reflected when probed on its own, but does not go through". What already goes through on its own need not be combined,
// the per-parameter round reported it; and things with no reflection at all do not produce a reflection by being put together either.
func (s *Scanner) groupForCombo(points []*model.InjectionPoint) [][]*model.InjectionPoint {
	byKey := map[string][]*model.InjectionPoint{}
	var order []string
	for _, p := range points {
		// only the locations that can be assigned at the same time within one request can be combined at all.
		// a path segment and a request header have just one position each, so they cannot form a pair.
		if p.Location != model.LocQuery && p.Location != model.LocForm {
			continue
		}
		info := s.reconFor(p)
		if info == nil || info.feasible {
			continue
		}
		key := p.Base.Method + " " + stripQueryString(p.Base.URL) + " " + string(p.Location)
		if _, ok := byKey[key]; !ok {
			order = append(order, key)
		}
		byKey[key] = append(byKey[key], p)
	}
	var out [][]*model.InjectionPoint
	for _, k := range order {
		g := byKey[k]
		if len(g) < 2 {
			continue
		}
		if len(g) > maxComboParams {
			g = g[:maxComboParams]
		}
		out = append(out, g)
	}
	return out
}

func stripQueryString(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func comboNames(g []*model.InjectionPoint) string {
	names := make([]string, 0, len(g))
	for _, p := range g {
		names = append(names, p.Name)
	}
	return strings.Join(names, "+")
}

// comboHit is one parameter's positioning result: where in the response its harmless marker landed.
type comboHit struct {
	point  *model.InjectionPoint
	info   *reconInfo
	canary string
	offset int
}

// probeCombo runs one positioning probe against an endpoint and returns whether a combinable injection point was reported.
func (s *Scanner) probeCombo(ctx context.Context, g []*model.InjectionPoint) bool {
	req := g[0].Base.Clone()
	if req.Headers == nil {
		req.Headers = http.Header{}
	}
	if req.Params == nil {
		req.Params = map[string][]string{}
	}
	canaries := make([]string, len(g))
	for i, p := range g {
		// only lowercase letters and digits, so it changes no HTML parsing state and is rewritten by no encoder.
		canaries[i] = detect.NewProbe().Canary()
		req.Params[p.Name] = []string{canaries[i]}
	}

	resp, err := s.cli.Do(ctx, req)
	if err != nil {
		return false
	}
	if resp.RateLimited {
		s.noteAuxInconclusive(req.URL) // the combo positioning for this endpoint is inconclusive, which is not "no combination"
	}
	if resp.Blocked {
		s.noteBlocked(req.URL)
		return false
	}
	if !resp.IsHTML() {
		return false
	}
	body := resp.Text()

	var hits []comboHit
	for i, p := range g {
		at := detect.FindAll(body, canaries[i])
		if len(at) == 0 {
			continue
		}
		info := s.reconFor(p)
		if info == nil {
			continue
		}
		// when one parameter reflects in several places only the first is taken: combined exploitation
		// needs just one reflection site, and taking them all would swell the number of adjacent pairs by their product.
		hits = append(hits, comboHit{point: p, info: info, canary: canaries[i], offset: at[0]})
	}
	if len(hits) < 2 {
		return false
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].offset < hits[j].offset })
	return s.reportCombos(req, body, hits)
}

// reportCombos finds the adjacent pairs that can be joined together among the reflection sites sorted by position.
func (s *Scanner) reportCombos(req *model.Request, body string, hits []comboHit) bool {
	for i := 0; i+1 < len(hits); i++ {
		a, b := hits[i], hits[i+1]
		if a.point.Name == b.point.Name {
			continue
		}
		// the context is taken from the conclusion of the separate probe, and both sides must land in the same kind of syntactic position before they can be joined into one payload.
		if a.info.sv.Context != b.info.sv.Context || a.info.sv.Quote != b.info.sv.Quote {
			continue
		}
		union := unionCharSet{a.info.sv, b.info.sv}
		if !payload.Feasible(a.info.sv.Context, a.info.sv.Quote, union) {
			continue // still does not go through even when unioned
		}
		gap := gapBetween(body, a, b)
		if len(gap) > maxComboGap || strings.ContainsAny(gap, "<>") {
			// with a tag in between, the two pieces sit in different nodes and cannot be joined
			continue
		}
		s.recordCombo(req, a, b, gap, union)
		return true // one item per endpoint is enough, the adjacent pairs inside one template repeat heavily
	}
	return false
}

// gapBetween returns the original text wedged between the two reflection sites.
func gapBetween(body string, a, b comboHit) string {
	start := a.offset + len(a.canary)
	end := b.offset
	if start > len(body) || end < start || end > len(body) {
		return ""
	}
	return body[start:end]
}

// unionCharSet unions the chars kept at each of the two reflections.
//
// The verdict on combined exploitation rests right here: as long as one of the two positions can get that character in verbatim, the whole payload can be assembled,
// because the payload is split by which character belongs where and sent in from the two parameters separately.
type unionCharSet []*detect.Survival

func (u unionCharSet) Allows(cs ...byte) bool {
	for _, c := range cs {
		ok := false
		for _, sv := range u {
			if sv.Kept[c] {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// recordCombo records one combination-type injection point.
func (s *Scanner) recordCombo(req *model.Request, a, b comboHit, gap string, union unionCharSet) {
	sv := a.info.sv
	cands := payload.Suggest(sv.Context, sv.Quote, sv.TagName, union, 3)
	split := splitSuggestions(cands, a.info.sv, b.info.sv, a.point.Name, b.point.Name)

	evidence := sv.Snippet
	if gap != "" {
		evidence += "   wedged between the two reflections: " + gap
	}

	f := &model.Finding{
		Kind:       model.KindReflected,
		Severity:   model.SevHigh,
		Confidence: model.ConfInjectable,
		URL:        effectiveURL(req),
		Method:     req.Method,
		Location:   a.point.Location,
		Param:      a.point.Name + " + " + b.point.Name + " (needs combining)",
		Context:    sv.Context,
		Evidence:   evidence,
		Kept: fmt.Sprintf("%s keeps %s; %s keeps %s",
			a.point.Name, a.info.sv.KeptString(), b.point.Name, b.info.sv.KeptString()),
		Reflections: 2,
		Suggested:   split,
		ProbeURL:    effectiveURL(req),
		CURL:        httpx.CURL(req, s.cfg),
		Remediation: remediationFor(sv.Context) +
			" each of these two parameters looks filtered on its own, but their reflection positions are adjacent, the payload can be split in two, sent separately and joined on the page, so both together must be fixed.",
	}
	s.record(f)
}

// splitSuggestions splits the candidate payloads into two pieces by the characters each of the two positions can get in.
//
// Stating "which half goes into which parameter" is what makes the conclusion actionable. Saying only "these two parameters can be combined"
// amounts to throwing the most troublesome step back at the human.
func splitSuggestions(cands []string, a, b *detect.Survival, nameA, nameB string) []string {
	var out []string
	for _, c := range cands {
		if i := splitPoint(c, a, b); i > 0 {
			out = append(out, fmt.Sprintf("%s=%s   and   %s=%s", nameA, c[:i], nameB, c[i:]))
		}
	}
	if len(out) == 0 && len(cands) > 0 {
		out = append(out, "reference payload "+cands[0]+" (you must split it yourself by the characters each of the two positions keeps)")
	}
	return out
}

// splitPoint finds the position where the payload can be split: every character in the first half is sent by a, every character in the second half by b.
func splitPoint(s string, a, b *detect.Survival) int {
	for i := 1; i < len(s); i++ {
		if carries(s[:i], a) && carries(s[i:], b) {
			return i
		}
	}
	return 0
}

// carries decides whether all the special characters in a piece of text can arrive verbatim through this reflection.
// Characters that are not in the probe set, letters and digits and the like, are always treated as sendable.
func carries(part string, sv *detect.Survival) bool {
	for i := 0; i < len(part); i++ {
		c := part[i]
		if _, probed := sv.Raw[c]; !probed {
			continue
		}
		if !sv.Kept[c] {
			return false
		}
	}
	return true
}
