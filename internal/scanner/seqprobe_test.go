package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/payload"
)

// The inert probe must never carry an attack signature.
//
// This one guards against a violation that really happened: when structural probing had just been
// built, the probe carried <script and javascript:, and 12 requests in the reconnaissance stage were
// judged by the practice target as "carrying an attack signature".
// The user's product standard says it plainly -- no harmful payload by default, or else the WAF
// notes us down and the chance to craft a bypass is lost along with it. The test found this out
// before I did.
//
// The signature list is kept identical to the one in recon_test.go; only changing both counts.
func TestInertFormsCarryNoAttackSignature(t *testing.T) {
	markers := []string{
		"alert(", "onerror=", "onload=", "onfocus=", "onmouseover=",
		"<script", "javascript:", "import(", "eval(",
	}
	ctxs := []model.Context{
		model.CtxHTMLText, model.CtxHTMLComment, model.CtxRCDATA,
		model.CtxAttrDouble, model.CtxAttrSingle, model.CtxAttrUnquoted,
		model.CtxAttrName, model.CtxTagName, model.CtxURLAttr,
		model.CtxEventHandler, model.CtxStyleBlock,
		model.CtxScriptString, model.CtxScriptTmpl, model.CtxScriptRegex,
		model.CtxScriptBlock, model.CtxScriptComment,
	}
	seen := map[string]bool{}
	for _, c := range ctxs {
		for _, q := range payload.SeqsFor(c) {
			if seen[q] {
				continue
			}
			seen[q] = true
			got := strings.ToLower(inertForm(q))
			for _, m := range markers {
				if strings.Contains(got, m) {
					t.Errorf("sequence %q has inert form %q, which contains the attack signature %q", q, got, m)
				}
			}
		}
	}
	if len(seen) == 0 {
		t.Fatal("not one sequence was enumerated, the test is as good as not run")
	}
}

// The inert form must still contain the sequence under test itself, or asking is as good as not asking.
func TestInertFormsKeepTheSequence(t *testing.T) {
	for _, q := range []string{
		payload.ScriptClose, payload.SeqSvg, payload.SeqImg,
		payload.SeqOnload, payload.SeqJavaScript, payload.SeqTmplSubst,
	} {
		if !strings.Contains(inertForm(q), q) {
			t.Errorf("sequence %q has inert form %q, which does not contain the sequence itself", q, inertForm(q))
		}
	}
}

// The inert form of a pseudo-protocol must strip it of its protocol status.
//
// A tag name is disabled by a suffix (<imgzzq is an unknown tag), a pseudo-protocol by a prefix --
// it only means anything while it occupies the start of the value, and padding a piece in front
// leaves it as nothing at all.
func TestPseudoProtocolInertFormIsPrefixed(t *testing.T) {
	got := inertForm(payload.SeqJavaScript)
	if strings.HasPrefix(got, payload.SeqJavaScript) {
		t.Errorf("the inert form of a pseudo-protocol must not start with the protocol itself, or it is still a protocol: %q", got)
	}
}
