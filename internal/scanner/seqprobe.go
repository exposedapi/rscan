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

// pendingSeqs lists the sequences this context may use that have not been asked about yet.
func pendingSeqs(sv *detect.Survival) []string {
	var pending []string
	for _, q := range payload.SeqsFor(sv.Context) {
		if _, asked := sv.Seqs[q]; asked {
			continue
		}
		pending = append(pending, q)
	}
	return pending
}

// seqFree reports whether this reflection site is exploitable without betting on a single
// sequence that has not been confirmed yet.
//
// The test is "treat every unasked sequence as blocked, does the conclusion still hold". When the
// quote is not encoded, closing the quote is enough and </script never has to be touched, so the
// site is seq-free; when the whole way out is </script><svg onload=..., it is not.
//
// Two decisions are made with this. needsSeqChecks spends an extra request only when the answer is
// no -- there is nothing to establish about a site that does not depend on the answer. And
// survivalScore prefers a seq-free site over one that is otherwise just as good: the seq-free one
// is exploitable on what has already been measured, while the other one is a bet that still has to
// be settled, and may yet be lost.
func seqFree(sv *detect.Survival) bool {
	if sv == nil {
		return false
	}
	pending := pendingSeqs(sv)
	if len(pending) == 0 {
		return true
	}
	denied := make(map[string]bool, len(pending))
	for _, q := range pending {
		denied[q] = true
	}
	return payload.Feasible(sv.Context, sv.Quote, &seqDenied{Survival: sv, denied: denied})
}

// needsSeqChecks returns which sequences still need confirming at this reflection site.
//
// Only when the whole exploitability rests on these strings is it worth asking once more; see
// seqFree for the test.
func needsSeqChecks(sv *detect.Survival) []string {
	// seqFree already answers "there is nothing left to ask", both when every sequence has been
	// asked about and when the way out does not run through any of them.
	if sv == nil || !payload.Feasible(sv.Context, sv.Quote, sv) || seqFree(sv) {
		return nil
	}
	return pendingSeqs(sv)
}

// seqAnchor picks out, from every place the sequence probe came back, the copy that is the same
// reflection site as sv.
//
// This cannot be done with sv.Offset. The sequence probe is a second request carrying a different
// value, so every offset in the new body has shifted by an unknown amount -- the probe values are
// not even the same length. What survives across the two responses is not the position but the
// shape of the place: which context the copy landed in, inside which tag and which attribute, and
// under which quote. So the new body is re-analysed and the copies are matched on that.
//
// Two ways are used, in order of how much they can be trusted:
//
//  1. The ordinal. When the page reflected the parameter the same number of times as it did for
//     the character probe, the nth copy is the nth copy -- still checked against the context
//     before it is believed, so a page that reordered its copies does not slip through.
//  2. The context alone. When the count changed, the only thing left to go by is the shape, and
//     it settles the question only if exactly one copy has it.
//
// Anything else is ambiguous and gets no answer, which the caller treats as "nothing established":
// a sequence nobody asked about counts as allowed (Survival.AllowsSeq), so the verdict stays as it
// was. That is the deliberate direction. Measuring at a copy that merely looks similar is how the
// reported false negative happened in the first place -- the strictest copy in the page spoke for
// every other one -- and a guess in that direction throws away real findings, which is worse than
// carrying an unconfirmed one forward for a person to check.
func seqAnchor(body string, starts []int, sv *detect.Survival, ord, total int) (int, int, bool) {
	refs := detect.Analyze(body, starts)
	byOffset := make(map[int]*model.Reflection, len(refs))
	for i := range refs {
		byOffset[refs[i].Offset] = &refs[i]
	}
	same := func(k int) bool {
		r := byOffset[starts[k]]
		return r != nil && sameSite(sv, r.Context, r.TagName, r.AttrName, r.Quote)
	}

	if len(starts) == total && ord >= 0 && ord < len(starts) && same(ord) {
		return starts[ord], ord, true
	}
	hit, n := 0, 0
	for k := range starts {
		if same(k) {
			hit, n = k, n+1
		}
	}
	if n == 1 {
		return starts[hit], hit, true
	}
	return 0, 0, false
}

// sameSite reports whether a copy found in a follow-up response sits in the same kind of place as
// the copy a verdict is about.
//
// The shape of the place is all there is to go on. A follow-up probe is a separate request
// carrying a different value, so nothing positional carries over -- not the offset, and not the
// surrounding bytes. The context, the host tag, the attribute and the quote do, because they come
// from the template rather than from the value.
func sameSite(sv *detect.Survival, ctx model.Context, tag, attr string, quote byte) bool {
	return sv != nil && ctx == sv.Context && tag == sv.TagName &&
		attr == sv.AttrName && quote == sv.Quote
}

// ordinalOf returns the position of sv among survs, counted the same way the sequence probe counts
// the copies in its own response, or -1 when it is not one of them.
//
// The offset is the key: it is the byte position of the copy in the character probe's response, so
// it is unique within that response, and Inspect hands the copies back in ascending order of it.
func ordinalOf(survs []detect.Survival, sv *detect.Survival) int {
	if sv == nil {
		return -1
	}
	for i := range survs {
		if survs[i].Offset == sv.Offset {
			return i
		}
	}
	return -1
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
// failed, it was blocked, there is no reflection, the copy cannot be told apart from its
// siblings), nothing is written and the verdict stays as it was -- failing to establish something
// must not drag down a conclusion that already held.
//
// survs is the full set of copies the character probe found, and sv one of them. Both are needed:
// one parameter may be reflected several times in one page, each copy escaped by a different piece
// of the template, and the answer is only worth anything if it is measured at the copy the verdict
// is actually about. See seqAnchor.
func (s *Scanner) confirmSeqs(ctx context.Context, p *model.InjectionPoint, survs []detect.Survival, sv *detect.Survival, seqs []string) {
	if len(seqs) == 0 || sv == nil {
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

	starts := detect.FindAll(body, marks[0])
	if len(starts) == 0 {
		return // this one did not reflect, not a single conclusion can be drawn
	}
	start, at, ok := seqAnchor(body, starts, sv, ordinalOf(survs, sv), len(survs))
	if !ok {
		return // which copy is which cannot be settled; nothing is established rather than guessed
	}

	// The walk may not cross into the next copy of the parameter, so the next copy's first
	// delimiter is the ceiling.
	hi := len(body)
	if at+1 < len(starts) {
		hi = starts[at+1]
	}

	segs := seqSegments(body, marks, start, hi)
	for i, q := range seqs {
		if i >= len(segs) {
			// The later segments no longer line up; what has already been established still
			// counts, the rest is not guessed.
			return
		}
		// Only appearing verbatim counts as getting through. Entity-encoded, with a backslash
		// inserted, or deleted -- none of those count.
		//
		// Not only "did it survive" is recorded, but also what the reflection actually looked like:
		// whoever is crafting a bypass by hand needs to know how the other side handled it --
		// &lt;/script, \x3c/script and <\/script are three completely different pieces of logic,
		// and the way around each is different too.
		sv.NoteSeq(q, strings.Contains(segs[i], q), segs[i])
	}
	s.Stats.SeqProbes.Add(1)
}

// seqSegments slices one copy of the sequence probe into the piece that came back for each
// sequence, in order.
//
// start is where this copy's first delimiter begins, and hi is a hard ceiling the walk may not
// read past. A copy the server cut short yields the pieces before the cut and nothing after it,
// which the caller treats as "the rest was not established".
//
// The ceiling is the point of this function. Every segment of the probe lies between this copy's
// first delimiter and the end of the same copy, so the next copy's first delimiter bounds it.
// Without the bound, a copy the server truncated loses its own closing delimiter, the search runs
// on, and the delimiter it finds belongs to the copy after it -- the segment then read spans the
// gap between two reflections and carries the next copy's bytes. That is not a near miss in the
// safe direction: if the next copy keeps </script verbatim, the spanning segment contains it too,
// and the sequence gets recorded as having survived at a site that in fact encoded it. Inspect
// bounds its own walk with maxEchoLen for the same reason; here the exact bound is known, so that
// is used instead of a length guess.
func seqSegments(body string, marks []string, start, hi int) []string {
	if len(marks) == 0 || start < 0 || hi > len(body) {
		return nil
	}
	cur := start + len(marks[0])
	out := make([]string, 0, len(marks)-1)
	for i := 1; i < len(marks); i++ {
		if cur > hi {
			return out
		}
		rel := strings.Index(body[cur:hi], marks[i])
		if rel < 0 {
			return out
		}
		out = append(out, body[cur:cur+rel])
		cur = cur + rel + len(marks[i])
	}
	return out
}
