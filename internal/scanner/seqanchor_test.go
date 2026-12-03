package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// keptAllBut builds a survival that kept every probed character except the ones listed.
func keptAllBut(ctx model.Context, quote byte, drop ...byte) detect.Survival {
	sv := detect.Survival{Context: ctx, Quote: quote, Complete: true, Kept: map[byte]bool{}}
	gone := map[byte]bool{}
	for _, c := range drop {
		gone[c] = true
	}
	for _, c := range detect.SpecialChars() {
		sv.Kept[c] = !gone[c]
	}
	return sv
}

// inTag fills in the host tag and attribute, which is what seqAnchor matches a copy on alongside
// the context and the quote. Analyze reports "script" for a JS string, and the tag plus the
// attribute name for an attribute value.
func inTag(sv detect.Survival, tag, attr string) detect.Survival {
	sv.TagName, sv.AttrName = tag, attr
	return sv
}

// The two JS strings of the bug report, as the character probe measured them: one with its quote
// escaped, so the only way out is closing the script element, and one with nothing escaped, where
// closing the quote is enough.
//
// Both are CtxScriptString and both work in the direct form, so the context rank and the tier
// cannot separate them. What separates them is that the second needs nothing confirmed.
func TestRankSurvivalsPrefersTheSiteThatNeedsNothingConfirmed(t *testing.T) {
	survs := []detect.Survival{
		keptAllBut(model.CtxScriptString, '\'', '\''), // first in the page, and the weaker one
		keptAllBut(model.CtxScriptString, '"'),
	}
	bets, free := &survs[0], &survs[1]

	if seqFree(bets) {
		t.Fatal("a JS string with its quote escaped has no way out that does not rest on a sequence")
	}
	if !seqFree(free) {
		t.Fatal("a JS string with nothing escaped can be broken out of by closing the quote alone")
	}
	if got, want := survivalScore(free), 10; got != want {
		t.Errorf("the site that needs nothing confirmed should score %d, got %d", want, got)
	}
	if got, want := survivalScore(bets), 12; got != want {
		t.Errorf("the site that rests on a sequence should score %d, got %d", want, got)
	}

	got := rankSurvivals(survs)
	if len(got) != 2 {
		t.Fatalf("both sites are exploitable, so both should be ranked; got %d", len(got))
	}
	if got[0] != free {
		t.Error("the site that needs nothing confirmed should be ranked first, even though it comes second in the page")
	}
	if got[1] != bets {
		t.Error("the weaker site should still be kept, as the fall-back when the sequence is refused")
	}
	if bestSurvival(survs) != free {
		t.Error("bestSurvival should agree with the head of the ranking")
	}
}

// The refinements inside a context must never promote a site past a context that is genuinely
// closer to code execution.
//
// This is the arithmetic the scoring rests on: a rank step is worth 10, and the two penalties
// together are worth less than that. Without it, adding the sequence penalty could reorder sites
// across contexts, which is a much bigger change than the tie-break it is meant to be.
func TestSurvivalScorePenaltiesStayInsideOneContextStep(t *testing.T) {
	ctxs := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxRCDATA,
		model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
		model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
		model.CtxEventHandler, model.CtxStyleBlock, model.CtxScriptData,
		model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
		model.CtxScriptBlock, model.CtxScriptComment, model.CtxUnknown,
	}
	// A spread of survivals: everything kept, nothing kept, and the quote escaped.
	for _, ctx := range ctxs {
		for _, quote := range []byte{0, '"', '\''} {
			for _, sv := range []detect.Survival{
				keptAllBut(ctx, quote),
				keptAllBut(ctx, quote, detect.SpecialChars()...),
				keptAllBut(ctx, quote, '"', '\''),
				keptAllBut(ctx, quote, '<', '>'),
			} {
				base := contextRank(ctx) * 10
				if got := survivalScore(&sv); got < base || got > base+9 {
					t.Errorf("context %s quote %q scored %d, outside the band [%d,%d] its rank reserves",
						ctx, string(quote), got, base, base+9)
				}
			}
		}
	}
}

// seqBody builds a response body with the probe's delimiters planted at several reflection sites,
// and returns it together with the offsets of each copy's first delimiter.
func seqBody(t *testing.T, marks []string, copies ...string) (string, []int) {
	t.Helper()
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html><body>\n")
	for _, c := range copies {
		b.WriteString(c)
		b.WriteString("\n")
	}
	b.WriteString("</body></html>")
	body := b.String()
	return body, detect.FindAll(body, marks[0])
}

// marksFor builds n delimiters the same way the sequence probe does.
func marksFor(base string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = base + string(rune('a'+i))
	}
	return out
}

// A copy the server cut short must not be read on into the copy that follows it.
//
// This is a false positive, not a false negative, and the nastiest kind: the chosen copy encodes
// </script, the next copy does not, and a walk with no ceiling splices the two together and
// records the sequence as having survived at a site that in fact neutralised it. The report would
// then hand a person a payload that cannot work.
func TestSeqSegmentsStopsAtTheNextCopy(t *testing.T) {
	marks := marksFor("abc123", 3)
	// The first copy loses everything after its opening delimiter; the second is intact and keeps
	// the sequence verbatim.
	cut := marks[0]
	whole := marks[0] + "</scriptzzq" + marks[1] + "<svgzzq" + marks[2]
	body, starts := seqBody(t, marks, "<p>"+cut+"</p>", "<p>"+whole+"</p>")
	if len(starts) != 2 {
		t.Fatalf("the body should hold two copies, found %d", len(starts))
	}

	segs := seqSegments(body, marks, starts[0], starts[1])
	for _, s := range segs {
		if strings.Contains(s, "</script") {
			t.Errorf("a segment read from the truncated copy carries the next copy's bytes: %q", s)
		}
	}
	if len(segs) != 0 {
		t.Errorf("the truncated copy establishes nothing, so no segment should be read; got %d: %q", len(segs), segs)
	}

	// Without the ceiling the walk runs on and finds the next copy's delimiter.
	loose := seqSegments(body, marks, starts[0], len(body))
	if len(loose) == 0 || !strings.Contains(loose[0], "</script") {
		t.Fatalf("the test no longer demonstrates the splice it guards against, got %q", loose)
	}
}

// The happy path: every segment comes back and is read as itself.
func TestSeqSegmentsReadsEverySegment(t *testing.T) {
	marks := marksFor("xy9876", 3)
	whole := marks[0] + "&lt;/scriptzzq" + marks[1] + "<svgzzq" + marks[2]
	body, starts := seqBody(t, marks, "<p>"+whole+"</p>")
	segs := seqSegments(body, marks, starts[0], len(body))
	if len(segs) != 2 {
		t.Fatalf("two sequences were asked about, so two segments should come back; got %d: %q", len(segs), segs)
	}
	if segs[0] != "&lt;/scriptzzq" || segs[1] != "<svgzzq" {
		t.Errorf("the segments should be read verbatim, got %q", segs)
	}
}

// When the page reflects the parameter the same number of times as before, the nth copy is the nth
// copy -- and the context still has to agree before that is believed.
func TestSeqAnchorUsesTheOrdinalWhenTheCountMatches(t *testing.T) {
	marks := marksFor("qq1122", 2)
	seg := marks[0] + "zz" + marks[1]
	body, starts := seqBody(t, marks,
		"<p>"+seg+"</p>",
		"<script>var a = '"+seg+"';</script>",
		"<script>var b = \""+seg+"\";</script>")
	if len(starts) != 3 {
		t.Fatalf("three copies expected, found %d", len(starts))
	}

	// The selected site is the third copy: a JS string in a double quote.
	sv := inTag(keptAllBut(model.CtxScriptString, '"'), "script", "")
	got, at, ok := seqAnchor(body, starts, &sv, 2, 3)
	if !ok {
		t.Fatal("with the count unchanged and the context agreeing, the copy should be identified")
	}
	if at != 2 || got != starts[2] {
		t.Errorf("the third copy is at offset %d (index 2), got offset %d (index %d)", starts[2], got, at)
	}
}

// When the count changed, the ordinal means nothing and the context has to settle it alone.
func TestSeqAnchorFallsBackToTheContextWhenTheCountChanges(t *testing.T) {
	marks := marksFor("rr3344", 2)
	seg := marks[0] + "zz" + marks[1]
	// The page dropped the text-node copy this time, so two came back where three were measured.
	body, starts := seqBody(t, marks,
		"<p>nothing here</p>",
		"<script>var a = '"+seg+"';</script>",
		"<a href=\"/next?q="+seg+"\">next</a>")
	if len(starts) != 2 {
		t.Fatalf("two copies expected, found %d", len(starts))
	}

	sv := inTag(keptAllBut(model.CtxScriptString, '\''), "script", "")
	got, at, ok := seqAnchor(body, starts, &sv, 2, 3)
	if !ok {
		t.Fatal("exactly one copy landed in a single-quoted JS string, so it should be identified")
	}
	if at != 0 || got != starts[0] {
		t.Errorf("the JS string is the first copy left, got offset %d (index %d)", got, at)
	}
}

// Two copies in the same kind of place, and a count that no longer matches: there is no honest way
// to say which is which, so nothing is established.
//
// Reporting the finding unconfirmed is the deliberate direction here. A sequence nobody asked
// about counts as allowed, so the verdict stays as it was and a person gets to check it; guessing
// a copy and recording a refusal is how the reported false negative happened.
func TestSeqAnchorGivesNoAnswerWhenTheCopiesAreAlike(t *testing.T) {
	marks := marksFor("ss5566", 2)
	seg := marks[0] + "zz" + marks[1]
	body, starts := seqBody(t, marks,
		"<script>var a = '"+seg+"';</script>",
		"<script>var b = '"+seg+"';</script>")
	if len(starts) != 2 {
		t.Fatalf("two copies expected, found %d", len(starts))
	}

	sv := inTag(keptAllBut(model.CtxScriptString, '\''), "script", "")
	if _, _, ok := seqAnchor(body, starts, &sv, 2, 3); ok {
		t.Error("two alike copies and a changed count cannot be told apart; no answer should be given")
	}
	// With the count unchanged the ordinal settles it, even though both copies look the same.
	if _, at, ok := seqAnchor(body, starts, &sv, 1, 2); !ok || at != 1 {
		t.Errorf("the ordinal should settle it when the count is unchanged, got index %d ok=%v", at, ok)
	}
}

// ordinalOf has to agree with the order Inspect hands the copies back in, which is ascending
// offset.
func TestOrdinalOfFindsTheCopyByItsOffset(t *testing.T) {
	survs := []detect.Survival{{Offset: 49}, {Offset: 274}, {Offset: 475}}
	for i := range survs {
		if got := ordinalOf(survs, &survs[i]); got != i {
			t.Errorf("the copy at offset %d is number %d, got %d", survs[i].Offset, i, got)
		}
	}
	if got := ordinalOf(survs, &detect.Survival{Offset: 999}); got != -1 {
		t.Errorf("a copy that is not one of them should give -1, got %d", got)
	}
	if got := ordinalOf(survs, nil); got != -1 {
		t.Errorf("no copy at all should give -1, got %d", got)
	}
}
