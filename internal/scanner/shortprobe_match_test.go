package scanner

import (
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// The short-probe refill writes the chosen copy's answers straight into the selected site, so
// choosing the wrong copy does not merely mislabel the finding -- it replaces the character
// verdicts the whole judgement turns on with another site's. These tests pin which copy is chosen.

// The ordinary case: the follow-up came back with the same copies, so the nth copy is the nth
// copy, and the shape of the place agrees.
func TestPickMatchingUsesTheOrdinalWhenTheCountMatches(t *testing.T) {
	got := []detect.Survival{
		inTag(keptAllBut(model.CtxHTMLText, 0), "p", ""),
		inTag(keptAllBut(model.CtxScriptString, '\''), "script", ""),
		inTag(keptAllBut(model.CtxScriptString, '"'), "script", ""),
	}
	sv := inTag(keptAllBut(model.CtxScriptString, '"'), "script", "")

	if m := pickMatching(got, &sv, 2, 3); m != &got[2] {
		t.Errorf("the third copy should be chosen; got %p want %p", m, &got[2])
	}
}

// Two copies in the same kind of place, and a follow-up that no longer lines up: there is no
// honest way to say which is which.
//
// This is the case that mattered. Taking the first copy with a matching context -- what this used
// to do -- hands the selected site its sibling's escaping, and a page putting one parameter in two
// differently escaped JS strings is the very shape this bug arrived in. Returning nothing leaves
// those characters unresolved instead, which is what the "we did not see clearly" count is for.
func TestPickMatchingRefusesToGuessBetweenAlikeCopies(t *testing.T) {
	strict := inTag(keptAllBut(model.CtxScriptString, '\'', '<', '>', '/'), "script", "")
	lax := inTag(keptAllBut(model.CtxScriptString, '\''), "script", "")
	got := []detect.Survival{strict, lax}
	sv := lax

	// The selected site was the only copy the first probe saw, so the counts do not match.
	if m := pickMatching(got, &sv, 0, 1); m != nil {
		which := "the stricter sibling"
		if m == &got[1] {
			which = "the laxer sibling"
		}
		t.Errorf("two alike copies cannot be told apart, so nothing should be chosen; got %s", which)
	}
	// The same copies, but now the count agrees and the ordinal settles it.
	if m := pickMatching(got, &sv, 1, 2); m != &got[1] {
		t.Errorf("with the count unchanged the ordinal should settle it; got %p want %p", m, &got[1])
	}
}

// When no copy landed in the same kind of place, nothing is chosen.
//
// The old fallbacks went to the first complete copy and then to the first copy of all, which hands
// over a copy from a context nobody asked about: an attribute's answers about the quote character
// written into a JS string's verdict, or a text node's about the angle brackets. There is no
// version of that which is better than admitting the characters are still unresolved.
func TestPickMatchingChoosesNothingWhenNoCopyIsTheSameSite(t *testing.T) {
	got := []detect.Survival{
		inTag(keptAllBut(model.CtxHTMLText, 0), "p", ""),
		inTag(keptAllBut(model.CtxAttrDouble, '"'), "input", "value"),
	}
	for i := range got {
		got[i].Complete = true
	}
	sv := inTag(keptAllBut(model.CtxScriptString, '\''), "script", "")

	if m := pickMatching(got, &sv, 0, 2); m != nil {
		t.Errorf("no copy is a JS string, so nothing should be chosen; got context %s", m.Context)
	}
	if m := pickMatching(got, &sv, 0, 0); m != nil {
		t.Errorf("an empty first probe settles nothing either; got context %s", m.Context)
	}
	if m := pickMatching(nil, &sv, 0, 0); m != nil {
		t.Error("a follow-up that came back with nothing should choose nothing")
	}
}

// The same host tag and attribute have to agree, not just the context.
//
// Two double-quoted attributes are the same context, and the detector reports which attribute of
// which tag each one is. A value reflected into both an input's value and a link's href is two
// different pieces of template with two different escaping rules.
func TestPickMatchingSeparatesTwoAttributesOfTheSameKind(t *testing.T) {
	got := []detect.Survival{
		inTag(keptAllBut(model.CtxAttrDouble, '"'), "input", "value"),
		inTag(keptAllBut(model.CtxAttrDouble, '"'), "a", "href"),
	}
	sv := inTag(keptAllBut(model.CtxAttrDouble, '"'), "a", "href")

	// Counts differ, so the ordinal is no help -- but only one copy is that attribute of that tag.
	if m := pickMatching(got, &sv, 0, 5); m != &got[1] {
		t.Errorf("the href is the matching site; got %p want %p", m, &got[1])
	}
}
