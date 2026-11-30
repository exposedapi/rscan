package verify

import (
	"strings"
	"testing"
)

// There must be no bare newline string literal in the injected scripts.
//
// This guard was bought with one silent drop to zero.
//
// The hook and the state-collection scripts both sit inside Go raw strings in backticks, which
// makes JS \n escapes very easy to get wrong: let one layer of tooling swallow the backslash
// while editing and it turns into
//
//	"...".split("
//	")
//
// that is, a string literal that spans two lines and is never closed. The browser throws a
// SyntaxError and not one line of the whole collection script executes -- and the scanner takes
// an error from Visit to mean "nothing on this page", so every single page comes out
// "spotlessly clean". The measured consequence: one real scan went from over three hundred
// findings to zero, without a single error message anywhere along the way.
//
// So strings of this kind always use String.fromCharCode(10), which depends on no layer's
// escaping at all.
func TestInjectedJSHasNoRawNewlineInStringLiteral(t *testing.T) {
	// All four injected scripts have to be checked -- they are all inside raw strings in backticks, so the risk is the same.
	for name, src := range map[string]string{
		"hookJS":         hookJS,
		"pageStateJS":    pageStateJS,
		"interactionJS":  interactionJS,
		"extractLinksJS": extractLinksJS,
	} {
		for i, line := range strings.Split(src, "\n") {
			// Count how many unescaped double quotes there are in one line. An odd number means
			// a string literal on this line spans into the next one -- and in JS that is a
			// syntax error.
			n := 0
			for j := 0; j < len(line); j++ {
				if line[j] != '"' {
					continue
				}
				if j > 0 && line[j-1] == '\\' {
					continue
				}
				n++
			}
			if n%2 != 0 {
				t.Errorf("%s line %d has an odd number of double quotes, a string spans lines:\n  %s",
					name, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// The collection script must return an object literal, and it must carry the few fields we
// depend on.
//
// When a field name does not match, nothing is reported as an error, it just makes the
// corresponding capability fail silently -- the same as the item above, the symptom is "nothing
// was found", not "something went wrong".
func TestStateJSReturnsExpectedFields(t *testing.T) {
	for _, field := range []string{
		"polluted:", "pollutedBy:", "hits:", "libs:",
	} {
		if !strings.Contains(pageStateJS, field) {
			t.Errorf("the collection script has no %s field, the corresponding capability will fail silently", field)
		}
	}
}

// The prototype-chain pollution trap in the hook must really store the value.
//
// If the setter only records and does not store, ({})["__rscanPP__"] !== undefined is always
// false and the pollution cannot be detected at all -- an "improvement" that was added and did
// away with an existing capability.
func TestPollutionTrapStoresTheValue(t *testing.T) {
	if !strings.Contains(hookJS, "__rscanPPStack") {
		t.Fatal("the hook has no trap for the pollution call stack")
	}
	// The trap's setter must define the value as an own property after recording it
	i := strings.Index(hookJS, "__rscanPPStack")
	tail := hookJS[i:]
	if !strings.Contains(tail, "Object.defineProperty(this, PPMARK") {
		t.Error("the trap's setter does not store the value, the pollution will not be detectable")
	}
}
