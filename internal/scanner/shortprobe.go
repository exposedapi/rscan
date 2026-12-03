package scanner

import (
	"context"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// probeGroups are the groups of the short probe.
//
// The full probe is over two hundred characters, and on a real site parameters often carry a length
// limit, so once it is truncated the second half can yield no conclusion at all.
// Grouped, each one is only some sixty characters, which can establish the key characters under the
// very same limit.
//
// The groups are ordered by "their value for judging exploitability": the four characters of the
// first group already decide whether most contexts can be broken through at all, so it is the
// shortest (some thirty characters) and will most likely come back whole however hard the
// truncation is.
var probeGroups = [][]byte{
	{'<', '>', 0x22, 0x27},                                   // angle brackets and both kinds of quote: decides the great majority of contexts
	{'(', ')', '=', ' ', 0x60, ';'},                          // what it takes to build an event handler and a call
	{'/', 0x5c, ':', '{', '}', '&', '$', '*', '-', '+', ','}, // the rest
}

// resolved judges whether a conclusion was reached for one character at this reflection site.
//
// Raw is written only when the segment for that character was located successfully, so "the key
// exists" is the same as "a conclusion was reached".
// Reaching no conclusion and being "filtered" are two different things -- the former must not be
// taken for protection holding.
func resolved(sv *detect.Survival, c byte) bool {
	if sv == nil {
		return false
	}
	_, ok := sv.Raw[c]
	return ok
}

// unresolvedChars returns the characters at this reflection site for which no conclusion has been reached yet.
func unresolvedChars(sv *detect.Survival) []byte {
	var out []byte
	for _, c := range detect.SpecialChars() {
		if !resolved(sv, c) {
			out = append(out, c)
		}
	}
	return out
}

// fillWithShortProbes fills in the character survival at one reflection site using the grouped short probes.
//
// It is called only when the full probe did not come back whole, and it fills in only the characters
// still missing -- the fewer are missing, the fewer follow-up requests are needed.
// It returns whether any new conclusion was filled in.
func (s *Scanner) fillWithShortProbes(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival) bool {
	missing := map[byte]bool{}
	for _, c := range unresolvedChars(sv) {
		missing[c] = true
	}
	if len(missing) == 0 {
		return false
	}

	gained := false
	for _, group := range probeGroups {
		if ctx.Err() != nil {
			return gained
		}
		// only send the groups that still have missing characters
		var need []byte
		for _, c := range group {
			if missing[c] {
				need = append(need, c)
			}
		}
		if len(need) == 0 {
			continue
		}

		pr := detect.NewProbeFor(need)
		resp, err := s.cli.Do(ctx, inject(p, pr.Value))
		if err == nil {
			markRL(ctx, resp) // rate limited: this group reached no conclusion, fold it into this injection point's "inconclusive"
		}
		if err != nil || resp.Blocked || !resp.IsHTML() {
			continue
		}
		survs := pr.Inspect(resp.Text())
		best := pickMatching(survs, sv.Context)
		if best == nil {
			continue
		}
		for _, c := range need {
			if raw, ok := best.Raw[c]; ok {
				sv.Raw[c] = raw
				sv.Kept[c] = best.Kept[c]
				delete(missing, c)
				gained = true
			}
		}
	}
	return gained
}

// pickMatching picks out the one reflection site with the same context from a group of them.
//
// The same parameter may reflect in several places. The follow-up has to pick the same syntactic
// position back, or another site's escaping rules get pinned wrongly on this one. When no site with
// the same context is found, it falls back to the first complete one.
func pickMatching(survs []detect.Survival, want model.Context) *detect.Survival {
	for i := range survs {
		if survs[i].Context == want {
			return &survs[i]
		}
	}
	for i := range survs {
		if survs[i].Complete {
			return &survs[i]
		}
	}
	if len(survs) > 0 {
		return &survs[0]
	}
	return nil
}

// mostPromising picks out the reflection site most worth a follow-up from a group of them.
//
// The basis for the choice is how hard the context is to exploit, the same contextRank that leads
// survivalScore -- the same value may land both in a link attribute and in a JS string, and the
// latter is closer to code execution, so the follow-up should be spent on it first.
//
// Only the rank, not the whole score: this is reached when no site is exploitable yet, so the
// refinements survivalScore adds on top (does the direct form work, does it rest on an unconfirmed
// sequence) are answers about a payload that cannot be built at all, and say nothing here. Which
// characters are still unaccounted for is what decides the follow-up, and that is the caller's job.
func mostPromising(survs []detect.Survival) *detect.Survival {
	var best *detect.Survival
	rank := 1 << 30
	for i := range survs {
		sv := &survs[i]
		if r := contextRank(sv.Context); r < rank {
			rank, best = r, sv
		}
	}
	return best
}
