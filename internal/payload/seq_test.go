package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// seqCS is a character set with sequence judgement, used to simulate protection where "every
// character survives but the whole string is blocked".
type seqCS struct {
	fakeCS
	blocked map[string]bool
}

func (c seqCS) AllowsSeq(seq string) bool { return !c.blocked[seq] }

// Every character surviving on its own does not mean they survive joined together.
//
// This one guards a real false positive. On 2026-09-23, scanning the OpenerRedirect on
// cafe.example.com, the parameter was joined into var resultUrl = "<reflection point>"; quotes
// and backslashes were both escaped, and the only way out was </script> closing the whole
// script block. Yet < > / all survived when probed one by one, so it was judged High and
// exploitable.
//
// Only when it was actually sent did we find the server side watching for exactly the string
// </script: the moment it appears, < is turned into &lt;, and case, space, slash and tab
// variants are all blocked. That "High" finding simply does not go through.
//
// A character probe is blind to this by construction -- it inserts a delimiter between every
// character, so those few characters never once appear adjacent.
func TestScriptCloseSequenceGatesFeasibility(t *testing.T) {
	// a JS string, quotes and backslashes escaped, leaving only the </script> route
	cs := seqCS{fakeCS: allowAll().without('"', 0x27, 0x5c), blocked: map[string]bool{}}

	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Fatal("it should be judged exploitable when the sequence is not blocked -- the </script> route is open")
	}

	cs.blocked[ScriptClose] = true
	if Feasible(model.CtxScriptString, '"', cs) {
		t.Error("</script is blocked as a whole string and the quote cannot get out either, so this should no longer be judged exploitable")
	}
}

// When the quote is not escaped this sequence should make no difference -- closing the quote is
// enough, there is no need to touch the script block.
func TestSequenceBlockDoesNotAffectOtherEscapeRoutes(t *testing.T) {
	cs := seqCS{fakeCS: allowAll(), blocked: map[string]bool{ScriptClose: true}}
	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Error("when the quote still survives, closing the quote is a way out, so it should not be judged as not going through just because </script is blocked")
	}
	// the selected payloads should no longer include the one that depends on that sequence
	for _, c := range Select(model.CtxScriptString, '"', "", cs, 0) {
		if c.Name == "js-close-script" {
			t.Error("js-close-script should no longer be recommended when </script is blocked")
		}
	}
}

// A character set that does not support sequence judgement must follow the old behaviour: the
// verdict must not be thrown away just because it cannot be asked.
//
// The leaning is the opposite of the character verdict's, deliberately: when the characters
// yield no verdict, false is returned (conservative, no exploitability claimed out of thin
// air); whereas sequences are not asked about at all by default, so returning false across the
// board would take a whole class of real vulnerabilities down with it.
func TestPlainCharSetKeepsOldBehaviour(t *testing.T) {
	cs := allowAll().without('"', 0x27, 0x5c)
	if !Feasible(model.CtxScriptString, '"', cs) {
		t.Error("a character set without the sequence capability should keep the original verdict")
	}
}

// Every structural fragment that appears in a payload must be declared as a sequence
// requirement.
//
// Leave one undeclared and the fix was for nothing: the template depending on it keeps holding
// without confirmation, and it often goes through the same door as the one that was declared.
// We measured it -- with only js-close-script declared, js-close-import-b64 took its place,
// both of them rely on </script to close the script block, and with the door shut neither gets
// through.
func TestPayloadBodiesDeclareTheirSequences(t *testing.T) {
	all := []string{
		ScriptClose, SeqSvg, SeqImg, SeqDetails,
		SeqOnload, SeqOnerror, SeqOntoggle, SeqOnfocus, SeqAutofocus,
		SeqOnmouse, SeqJavaScript, SeqTmplSubst,
	}
	for i := range templates {
		t2 := &templates[i]
		declared := map[string]bool{}
		for _, q := range t2.RequiresSeqs {
			declared[q] = true
		}
		for _, q := range all {
			if !strings.Contains(t2.Body, q) {
				continue
			}
			if !declared[q] {
				t.Errorf("the payload of template %s contains %q, but it is not declared as a sequence requirement", t2.Name, q)
			}
		}
	}
}

// Every context must be able to list the sequences it may use, so one confirmation probe can
// ask about them all.
func TestSeqsForCoversEachContext(t *testing.T) {
	cases := map[model.Context][]string{
		model.CtxHTMLText:     {SeqSvg, SeqOnload, ScriptClose},
		model.CtxAttrDouble:   {SeqSvg, SeqOnload},
		model.CtxURLAttr:      {SeqJavaScript},
		model.CtxScriptString: {ScriptClose},
		model.CtxScriptTmpl:   {SeqTmplSubst},
	}
	for ctx, want := range cases {
		got := map[string]bool{}
		for _, q := range SeqsFor(ctx) {
			got[q] = true
		}
		for _, q := range want {
			if !got[q] {
				t.Errorf("context %s should contain the sequence %q, got %v", ctx, q, SeqsFor(ctx))
			}
		}
	}
	// a context with no template should not produce sequences out of thin air
	if n := len(SeqsFor(model.Context("nonexistent"))); n != 0 {
		t.Errorf("an unknown context should have no sequence requirement, got %d", n)
	}
}

// The verdict and the selection must always agree.
//
// This one patches up a self-inflicted problem: the sequence check was at first added only to
// SelectTier and forgotten in FeasibleTier -- which has a loop of its own. The result was that
// the verdict says "it goes through" while the selection cannot give a single payload, and the
// report then carries a High finding with no usable payload at all.
// With the two functions each running their own loop, there has to be a test that pins them
// together.
func TestFeasibleAndSelectNeverDisagree(t *testing.T) {
	ctxs := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxRCDATA,
		model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
		model.CtxURLAttr, model.CtxEventHandler,
		model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
		model.CtxScriptBlock, model.CtxScriptComment,
	}
	quotes := []byte{0, '"', 0x27}
	sets := []CharSet{
		allowAll(),
		allowAll().without('"', 0x27, 0x5c),
		allowAll().without('<', '>'),
		seqCS{fakeCS: allowAll(), blocked: map[string]bool{ScriptClose: true}},
		seqCS{fakeCS: allowAll().without('"', 0x27, 0x5c), blocked: map[string]bool{ScriptClose: true}},
		seqCS{fakeCS: allowAll().without('<'), blocked: map[string]bool{ScriptClose: true}},
	}

	for _, c := range ctxs {
		for _, q := range quotes {
			for i, cs := range sets {
				feasible := Feasible(c, q, cs)
				picked := len(Select(c, q, "", cs, 0)) > 0 ||
					len(SelectTier(c, q, "", cs, 0, TierEvasive)) > 0
				if feasible != picked {
					t.Errorf("context %s quote %q character set #%d: verdict=%v but selection gives payload=%v",
						c, q, i, feasible, picked)
				}
			}
		}
	}
}
