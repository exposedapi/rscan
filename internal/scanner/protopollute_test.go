package scanner

import (
	"strings"
	"testing"
)

// A pollution vector must never be sent into the query string.
//
// This is the only place in the whole feature that can do real harm, so it is pulled out and tested
// on its own.
// When __proto__[x]=1 is sent into the query string, every form on the Node side that merges query
// parameters into an object can be polluted, and the server's Object.prototype is shared by the
// whole site -- that would affect the other users of this site, which counts as a destructive
// action.
// A fragment, by contrast, stays entirely inside the browser and is not sent out with the request.
func TestPollutionVectorsStayInFragment(t *testing.T) {
	for _, v := range ppVectors() {
		if !ppVectorLooksSafe(v) {
			t.Errorf("vector %q would be sent to the server as a query string", v)
		}
		// the vector itself should carry no host or scheme -- that would mean it was assembled in the wrong place
		if strings.Contains(v, "://") || strings.HasPrefix(v, "/") {
			t.Errorf("vector %q does not look like fragment content", v)
		}
	}
	if len(ppVectors()) == 0 {
		t.Fatal("not a single vector, which amounts to this feature being off")
	}
}

// Every one of the bypass forms has to be covered.
//
// Blocking only the name __proto__ is the most common half-hearted fix, the constructor.prototype
// road goes through all the same. Only trying both can be called getting the statement right.
func TestPollutionVectorsCoverBypassForms(t *testing.T) {
	all := strings.Join(ppVectors(), " ")
	for _, want := range []string{"__proto__[", "__proto__.", "constructor[prototype]", "constructor.prototype"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing form %q", want)
		}
	}
	// every one has to carry the mark, otherwise the detection side cannot read it
	for _, v := range ppVectors() {
		if !strings.Contains(v, ppMarker) {
			t.Errorf("vector %q does not carry the mark %s, the browser side cannot read a result out", v, ppMarker)
		}
	}
}

// The mark name has to be odd enough not to collide with a property of the page's own.
//
// The consequence of a collision is taking a property the page had all along for successful
// pollution and reporting a false one.
func TestPollutionMarkerIsDistinctive(t *testing.T) {
	if len(ppMarker) < 8 {
		t.Errorf("the mark %q is too short, it collides with a page property easily", ppMarker)
	}
	for _, common := range []string{"id", "name", "type", "value", "data", "key", "length", "toString"} {
		if strings.EqualFold(ppMarker, common) {
			t.Errorf("the mark must not use a common property name like %q", common)
		}
	}
}

// The safety criterion itself has to tell right from wrong -- otherwise it amounts to not being written at all.
func TestVectorSafetyCheckActuallyDiscriminates(t *testing.T) {
	safe := []string{"?__proto__[x]=1", "__proto__[x]=1", "?a.b=1"}
	unsafe := []string{"a=1&__proto__[x]=1", "x?y&__proto__[z]=1"}
	for _, v := range safe {
		if !ppVectorLooksSafe(v) {
			t.Errorf("%q should be judged safe", v)
		}
	}
	for _, v := range unsafe {
		if ppVectorLooksSafe(v) {
			t.Errorf("%q should not be judged safe", v)
		}
	}
}
