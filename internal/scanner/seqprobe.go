package scanner

import (
	"context"
	"strings"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// seqTail is appended after the sequence under test to make the whole probe inert.
//
// Three letters, lowercase only, which no encoder will ever change.
const seqTail = "zzq"

// inertForm rewrites a structural fragment into a form that "yields a verdict while nothing at all happens".
//
// There are two directions for the rewrite, depending on what makes the fragment take effect:
//
// For the ones that take effect through their own content (tag names, event attribute names),
// appending letters is enough -- <imgzzq is an unknown tag, it neither renders nor executes;
// onloadzzq is not a valid event name and will never fire. The WAF, meanwhile, mostly matches by
// prefix or by substring, and it will be run into just the same: measured on cafe.example.com,
// <imgzzq had its < turned into &lt; exactly as before.
//
// For the ones that take effect through their position (a pseudo-protocol such as javascript: has
// to occupy the start of the URL), the letters go in front instead -- zzqjavascript: is not a
// protocol at all, yet the byte sequence is kept verbatim, so a WAF matching by substring still
// matches it.
//
// This one is the direct implementation of the user's product standard: no harmful payload by
// default, so the WAF never notes us down and the chance to craft a bypass is not lost along with
// it. The inert probe both holds that line and asks what needed asking.
func inertForm(seq string) string {
	switch seq {
	case payload.SeqJavaScript:
		// a pseudo-protocol only means anything at the start of the value, so padding a piece in front disables it completely
		return seqTail + seq
	case payload.SeqTmplSubst:
		// Add the closing brace, so an unclosed interpolation is not left behind to turn the page's script into a syntax error.
		// ${zzq} evaluates a non-existent identifier and executes none of the code we supplied.
		return seq + seqTail + "}"
	default:
		return seq + seqTail
	}
}

// seqDenied wraps a Survival and pretends certain sequences were blocked, to probe whether the verdict flips.
type seqDenied struct {
	*detect.Survival
	denied map[string]bool
}

func (d *seqDenied) AllowsSeq(seq string) bool {
	if d.denied[seq] {
		return false
	}
	return d.Survival.AllowsSeq(seq)
}

// needsSeqChecks returns which sequences still need confirming at this reflection site.
//
// The test is "treat them all as blocked, does the conclusion flip". If it does not, there is some
// other route available and there is no call to spend this extra request -- when the quote is not
// encoded, closing the quote is enough and </script need not be touched at all.
// Only when the whole exploitability rests on these strings is it worth asking once more.
func needsSeqChecks(sv *detect.Survival) []string {
	if sv == nil || !payload.Feasible(sv.Context, sv.Quote, sv) {
		return nil
	}
	var pending []string
	denied := map[string]bool{}
	for _, q := range payload.SeqsFor(sv.Context) {
		if _, asked := sv.Seqs[q]; asked {
			continue
		}
		pending = append(pending, q)
		denied[q] = true
	}
	if len(pending) == 0 {
		return nil
	}
	if payload.Feasible(sv.Context, sv.Quote, &seqDenied{Survival: sv, denied: denied}) {
		return nil // there is another way out, it does not depend on these sequences
	}
	return pending
}

// confirmSeqs uses one inert probe to establish in a single go whether several sequences get
// through verbatim.
//
// One request asks about all of them rather than one request per sequence: the sequences are
// separated by random delimiters, and what comes back is sliced on those delimiters and judged
// segment by segment. This is the same idea as the character probe; the only difference is that
// here each segment is a whole string rather than a single character.
//
// The verdicts are written straight back into sv. When nothing can be established (the request
// failed, it was blocked, there is no reflection), nothing is written and the verdict stays as it
// was -- failing to establish something must not drag down a conclusion that already held.
func (s *Scanner) confirmSeqs(ctx context.Context, p *model.InjectionPoint, sv *detect.Survival, seqs []string) {
	if len(seqs) == 0 {
		return
	}
	if s.guard != nil && s.guard.isDown(p.Base.URL) {
		return
	}

	base := detect.RandToken(6)
	marks := make([]string, len(seqs)+1)
	var b strings.Builder
	for i := range marks {
		marks[i] = base + string(rune('a'+i))
		b.WriteString(marks[i])
		if i < len(seqs) {
			b.WriteString(inertForm(seqs[i]))
		}
	}

	resp, err := s.cli.Do(ctx, inject(p, b.String()))
	if err == nil {
		markRL(ctx, resp) // rate limited: the sequences were not established, fold it into this injection point's mark
	}
	if err != nil || resp == nil || resp.Blocked || !resp.IsHTML() {
		return
	}
	body := resp.Text()

	start := strings.Index(body, marks[0])
	if start < 0 {
		return // this one did not reflect, not a single conclusion can be drawn
	}
	cur := start + len(marks[0])
	for i, q := range seqs {
		next := marks[i+1]
		rel := strings.Index(body[cur:], next)
		if rel < 0 {
			return // the later segments no longer line up; what has already been established still counts, the rest is not guessed
		}
		// Only appearing verbatim counts as getting through. Entity-encoded, with a backslash
		// inserted, or deleted -- none of those count.
		//
		// Not only "did it survive" is recorded, but also what the reflection actually looked like:
		// whoever is crafting a bypass by hand needs to know how the other side handled it --
		// &lt;/script, \x3c/script and <\/script are three completely different pieces of logic,
		// and the way around each is different too.
		got := body[cur : cur+rel]
		sv.NoteSeq(q, strings.Contains(got, q), got)
		cur = cur + rel + len(next)
	}
	s.Stats.SeqProbes.Add(1)
}
