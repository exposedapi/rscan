package scanner

import (
	"os"
	"strings"
	"testing"
)

// Every sink name this package keys a table on has to be a label that
// internal/verify/hook.go actually reports. Nothing checks this for us: a key nobody emits is
// simply never looked up, so the table entry is dead and the sink quietly takes the default
// branch. That is how "Range.createContextualFragment" sat in htmlSinks unnoticed -- the hook
// reports the bare method name, so the entry never matched, the sink fell through to the generic
// payload tail with no quote breakout, and needsAngle was false for it as well.
//
// The hook is a JavaScript string constant in another package and unexported, so this reads the
// source file as text, the same way the web tests anchor on app.js.
func TestHTMLSinkNamesAreLabelsTheHookEmits(t *testing.T) {
	b, err := os.ReadFile("../verify/hook.go")
	if err != nil {
		t.Fatalf("read the hook source: %v", err)
	}
	hook := string(b)

	// Two labels are built at runtime rather than written out whole, so for those the part after
	// the prefix is what has to appear in the hook:
	//   wrapFn(jq.fn, names[n], "jQuery." + names[n], 0)
	//   sink("setAttribute:" + ln, v)
	dynamic := []string{"jQuery.", "setAttribute:"}

	for sink := range htmlSinks {
		if strings.Contains(hook, `"`+sink+`"`) {
			continue
		}
		matched := false
		for _, p := range dynamic {
			if rest := strings.TrimPrefix(sink, p); rest != sink && strings.Contains(hook, `"`+rest+`"`) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("htmlSinks has %q, but internal/verify/hook.go never reports that label: "+
				"the entry is dead, so the sink gets the generic payloads instead of the HTML ones", sink)
		}
	}
}

// The other direction, narrower on purpose: a sink the hook reports and that parses its argument
// as HTML has to be in htmlSinks, or it is paid out with payloads that cannot break out of a
// quoted attribute. Only the labels written out whole in the hook are listed here; the jQuery
// family is covered by the loop above.
func TestHookHTMLSinksAreAllInTheTable(t *testing.T) {
	for _, sink := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML",
		"document.write", "document.writeln",
		"DOMParser.parseFromString", "createContextualFragment",
		"iframe.srcdoc", "setHTML", "shadowRoot.innerHTML",
	} {
		if !htmlSinks[sink] {
			t.Errorf("the hook reports %q and it parses its argument as HTML, "+
				"but htmlSinks does not have it, so it never gets an HTML payload", sink)
		}
	}
}
