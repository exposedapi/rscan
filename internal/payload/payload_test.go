package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// fakeCS simulates character survival under some filtering policy.
type fakeCS struct{ allowed map[byte]bool }

func (f fakeCS) Allows(cs ...byte) bool {
	for _, c := range cs {
		if !f.allowed[c] {
			return false
		}
	}
	return true
}

// allowAll derives straight from the probe's character set, instead of a hand-written list.
// Hand-written, the two sides would quietly drift apart: the probe gains a new character and
// this one does not follow, so a template depending on that character would never be selected
// in the tests, while the tests stay green.
func allowAll() fakeCS {
	m := map[byte]bool{}
	for _, c := range detect.SpecialChars() {
		m[c] = true
	}
	return fakeCS{allowed: m}
}

func (f fakeCS) without(cs ...byte) fakeCS {
	m := map[byte]bool{}
	for k, v := range f.allowed {
		m[k] = v
	}
	for _, c := range cs {
		delete(m, c)
	}
	return fakeCS{allowed: m}
}

func names(cands []Candidate) []string {
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.Name
	}
	return out
}

func TestTokenIsNumeric(t *testing.T) {
	for i := 0; i < 500; i++ {
		tok := NewToken()
		if len(tok) != 9 {
			t.Fatalf("token should be 9 digits, got %q", tok)
		}
		for _, c := range tok {
			if c < '0' || c > '9' {
				t.Fatalf("the token must be digits only, otherwise alert() needs quotes: %q", tok)
			}
		}
		if tok[0] == '0' {
			t.Fatalf("the token should have no leading zero, otherwise it may be taken as octal: %q", tok)
		}
	}
}

// TestHTMLTextNoFilter: with no filtering at all, the first choice should be the automatically
// triggered and generally applicable svg onload.
func TestHTMLTextNoFilter(t *testing.T) {
	cands := Select(model.CtxHTMLText, 0, "", allowAll(), 0)
	if len(cands) == 0 {
		t.Fatal("a payload should be selected when there is no filtering")
	}
	if cands[0].Name != "html-svg-onload" {
		t.Errorf("first choice should be html-svg-onload, got order %v", names(cands))
	}
	if !strings.Contains(cands[0].Value, cands[0].Token) {
		t.Error("the rendered payload must contain the token")
	}
	if strings.Contains(cands[0].Value, phToken) {
		t.Error("the placeholder was not replaced")
	}
	for _, c := range cands {
		if strings.Contains(c.Value, phQuote) || strings.Contains(c.Value, phTag) {
			t.Errorf("%s still has a leftover placeholder: %q", c.Name, c.Value)
		}
	}
}

// TestHTMLEscapedYieldsNothing: no payload should be selected under proper HTML entity
// encoding.
// This one decides directly whether the scanner reports a false positive on a page that got
// its protection right.
func TestHTMLEscapedYieldsNothing(t *testing.T) {
	cs := allowAll().without(chLT, chGT, chDQ, chSQ, '&')
	for _, ctx := range []model.Context{model.CtxHTMLText, model.CtxAttrDouble, model.CtxAttrSingle} {
		if got := Select(ctx, 0x22, "", cs, 0); len(got) != 0 {
			t.Errorf("context %s is encoded, no payload should be selected, got %v", ctx, names(got))
		}
	}
}

// TestAttrOnlyAngleBracketsFiltered: the blacklist removes angle brackets only and lets quotes
// through.
// In an attribute context this can still be broken through, and the scanner must find it.
func TestAttrOnlyAngleBracketsFiltered(t *testing.T) {
	cs := allowAll().without(chLT, chGT)
	cands := Select(model.CtxAttrDouble, 0x22, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("quotes are not filtered, so an attribute context should still be exploitable")
	}
	if cands[0].Name != "attr-autofocus" {
		t.Errorf("first choice should be attr-autofocus, which needs no angle brackets, got %v", names(cands))
	}
	v := cands[0].Value
	if strings.ContainsAny(v, "<>") {
		t.Errorf("the selected payload should contain no angle bracket: %q", v)
	}
	if !strings.HasPrefix(v, "\"") {
		t.Errorf("an escape from a double-quoted attribute should start with a double quote: %q", v)
	}
	if !cands[0].Auto {
		t.Error("autofocus counts as automatically triggered")
	}
}

// TestQuoteSubstitution: single- and double-quoted attributes each use the correct closing
// character.
func TestQuoteSubstitution(t *testing.T) {
	sq := Select(model.CtxAttrSingle, 0x27, "", allowAll(), 1)
	if len(sq) == 0 || !strings.HasPrefix(sq[0].Value, "'") {
		t.Errorf("a single-quoted attribute should be closed with a single quote: %+v", sq)
	}
	dq := Select(model.CtxAttrDouble, 0x22, "", allowAll(), 1)
	if len(dq) == 0 || !strings.HasPrefix(dq[0].Value, "\"") {
		t.Errorf("a double-quoted attribute should be closed with a double quote: %+v", dq)
	}
	uq := Select(model.CtxAttrUnquoted, 0, "", allowAll(), 1)
	if len(uq) == 0 || !strings.HasPrefix(uq[0].Value, ">") {
		t.Errorf("an unquoted attribute needs no closing quote and should close the tag directly: %+v", uq)
	}
}

// TestJSStringEscapedButScriptTagAllowed is the most valuable case of all.
// The backend dutifully backslash-escaped the JS string but forgot to handle </script>, so the
// quote cannot be used, yet closing the script block still goes through.
func TestJSStringEscapedButScriptTagAllowed(t *testing.T) {
	cs := allowAll().without(chDQ, chSQ, chBT)
	cands := Select(model.CtxScriptString, 0x22, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("a payload should still be selected when quotes are escaped but </script> is not filtered")
	}
	if cands[0].Name != "js-close-script" {
		t.Errorf("js-close-script should be selected, got %v", names(cands))
	}
	if !strings.HasPrefix(cands[0].Value, "</script>") {
		t.Errorf("the payload should start by closing the script tag: %q", cands[0].Value)
	}
}

// TestJSTemplateSubstitution: inside a template literal, execution needs no quote at all.
func TestJSTemplateSubstitution(t *testing.T) {
	cs := allowAll().without(chDQ, chSQ, chBT, chLT, chGT)
	cands := Select(model.CtxScriptTmpl, 0x60, "", cs, 0)
	if len(cands) == 0 {
		t.Fatal("template literal interpolation does not depend on a quote, so a payload should be selected")
	}
	if cands[0].Name != "js-template-subst" {
		t.Errorf("js-template-subst should be selected, got %v", names(cands))
	}
	if !strings.HasPrefix(cands[0].Value, "${") {
		t.Errorf("the payload should be in interpolation form: %q", cands[0].Value)
	}
}

// TestRCDATATagSubstitution: an RCDATA region must close the correct host tag.
func TestRCDATATagSubstitution(t *testing.T) {
	cands := Select(model.CtxRCDATA, 0, "textarea", allowAll(), 1)
	if len(cands) == 0 || !strings.HasPrefix(cands[0].Value, "</textarea>") {
		t.Fatalf("inside textarea it should close textarea: %+v", cands)
	}
	cands = Select(model.CtxRCDATA, 0, "title", allowAll(), 1)
	if len(cands) == 0 || !strings.HasPrefix(cands[0].Value, "</title>") {
		t.Fatalf("inside title it should close title: %+v", cands)
	}
}

// TestAutoFirst: the automatically triggerable ones come before those that need interaction.
func TestAutoFirst(t *testing.T) {
	cands := Select(model.CtxURLAttr, 0x22, "", allowAll(), 0)
	seenManual := false
	for _, c := range cands {
		if !c.Auto {
			seenManual = true
		} else if seenManual {
			t.Errorf("the automatically triggered %s came after a payload that needs interaction: %v", c.Name, names(cands))
		}
	}
}

// TestLimitRespected: the request budget is controlled by this cap.
func TestLimitRespected(t *testing.T) {
	if got := Select(model.CtxHTMLText, 0, "", allowAll(), 2); len(got) != 2 {
		t.Errorf("limit=2 should return 2, got %d", len(got))
	}
}

// TestEveryContextCovered: every exploitable context must have at least one template.
func TestEveryContextCovered(t *testing.T) {
	cov := ContextsCovered()
	want := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxAttrDouble, model.CtxAttrSingle,
		model.CtxAttrUnquoted, model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
		model.CtxEventHandler, model.CtxScriptString, model.CtxScriptTmpl,
		model.CtxScriptBlock, model.CtxScriptComment, model.CtxStyleBlock, model.CtxRCDATA,
	}
	for _, c := range want {
		if cov[c] == 0 {
			t.Errorf("context %s is covered by no payload template", c)
		}
	}
}

// TestEveryRequiredCharIsProbed is an invariant test.
//
// Every "character that must survive" written in a payload template must actually have been
// probed by the probe. Require a character that was not probed and Allows returns false for
// ever, so that template is never selected -- with no error reported at all, showing up as
// "the scanner simply cannot find it".
// We really did fall into this trap: an evasive-tier template required the comma, the comma
// was not in the probe's character set at the time, and the whole tier of templates was
// effectively dead weight.
func TestEveryRequiredCharIsProbed(t *testing.T) {
	probed := map[byte]bool{}
	for _, c := range detect.SpecialChars() {
		probed[c] = true
	}
	for i := range templates {
		tpl := &templates[i]
		for _, c := range tpl.Requires {
			if !probed[c] {
				t.Errorf("template %s requires the character %q, but the probe does not probe it; that template can never be selected",
					tpl.Name, string(c))
			}
		}
	}
}

// TestEvasiveTierCoversMainContexts checks that the evasive tier covers the main contexts.
func TestEvasiveTierCoversMainContexts(t *testing.T) {
	covered := map[model.Context]bool{}
	for i := range templates {
		if templates[i].Tier != TierEvasive {
			continue
		}
		for _, c := range templates[i].Contexts {
			covered[c] = true
		}
	}
	for _, want := range []model.Context{
		model.CtxHTMLText, model.CtxScriptString, model.CtxScriptBlock,
		model.CtxScriptTmpl, model.CtxAttrDouble, model.CtxRCDATA,
	} {
		if !covered[want] {
			t.Errorf("the evasive tier does not cover context %s", want)
		}
	}
	if CountTier(TierEvasive) == 0 {
		t.Fatal("the evasive tier should not be empty")
	}
}

// TestEvasivePayloadHidesKeyword checks that no keyword is visible in an evasive-tier payload.
// That is exactly why it passes through a WAF that matches on signatures.
func TestEvasivePayloadHidesKeyword(t *testing.T) {
	cands := SelectTier(model.CtxScriptString, 0x22, "", allowAll(), 5, TierEvasive)
	if len(cands) == 0 {
		t.Fatal("the JS string context should have an evasive-tier payload")
	}
	c := cands[0]
	if strings.Contains(c.Value, "alert") {
		t.Errorf("the word alert should not appear in an evasive-tier payload: %s", c.Value)
	}
	if !strings.Contains(c.Value, "base64,") {
		t.Errorf("an evasive-tier payload should be in base64 form: %s", c.Value)
	}
	if c.Locator == c.Token {
		t.Error("the locator of an encoded payload cannot be the token itself, the token does not exist in the plaintext")
	}
	if !strings.HasPrefix(c.Locator, "import(") {
		t.Errorf("the locator should start at import, so that the reflection site is in a bare JS position: %q", c.Locator)
	}
	if !strings.Contains(c.Value, c.Locator) {
		t.Error("the locator must be part of the payload")
	}
}

// TestDirectTierIsDefault checks that the default uses the direct form only.
func TestDirectTierIsDefault(t *testing.T) {
	cands := Select(model.CtxScriptString, 0x22, "", allowAll(), 10)
	for _, c := range cands {
		if c.Tier != TierDirect {
			t.Errorf("the default selection should contain no evasive-tier template: %s", c.Name)
		}
		if c.Locator != c.Token {
			t.Errorf("the locator of a direct form should be the token itself: %s", c.Name)
		}
	}
}

// TestCleanTokenAvoidsBase64Specials checks that the encoded token contains no plus sign and
// no slash, so that the required character set of the evasive-tier templates is deterministic.
func TestCleanTokenAvoidsBase64Specials(t *testing.T) {
	for i := 0; i < 300; i++ {
		b := scriptB64(cleanToken())
		if strings.ContainsAny(b, "+/") {
			t.Fatalf("no plus sign or slash should appear in the base64: %s", b)
		}
	}
}

// Code cannot be executed directly inside a regex literal -- a slash must close the regex
// first.
//
// This one guards the new false positive nearly created while fixing the regex lexing: the
// bare-code slot has a js-bare template that is judged feasible on just the three characters
// ( ) ;, with the payload ;alert(1);. Yet those same three characters, landing in a regex
// literal, are only regex source and not one line of them executes. At one point there was a
// thought of classing the regex as bare code, which would have amounted to trading one false
// positive for another.
func TestRegexContextRequiresClosingSlash(t *testing.T) {
	// parentheses and a semicolon but no slash: it does not go through
	noSlash := allowAll().without('/')
	if Feasible(model.CtxScriptRegex, 0, noSlash) {
		t.Error("a regex literal should not be judged exploitable when the slash is filtered -- without closing the regex no statement can be joined on")
	}

	// the slash survives: only then can it go through at all
	if !Feasible(model.CtxScriptRegex, 0, allowAll()) {
		t.Error("it should be judged exploitable when the slash, the parentheses and the semicolon are all present")
	}

	// the selected payload must genuinely close the regex first
	for _, c := range Select(model.CtxScriptRegex, 0, "", allowAll(), 0) {
		if len(c.Value) == 0 {
			continue
		}
		if c.Name == "js-close-script" {
			continue // this one ends the whole script block with </script>, so it needs no regex close
		}
		if c.Value[0] != '/' {
			t.Errorf("template %s does not close the regex first: %q", c.Name, c.Value)
		}
	}
}

// The bare-code template should not land on a regex literal.
func TestBareJSTemplateExcludesRegexContext(t *testing.T) {
	for _, c := range Select(model.CtxScriptRegex, 0, "", allowAll(), 0) {
		if c.Name == "js-bare" {
			t.Error("js-bare writes a statement directly, which does not execute inside a regex, so it should not be selected")
		}
	}
}
