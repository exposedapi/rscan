package payload

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestScriptDataNeedsAngleBracket is the key one this fix has to hold on to.
//
// Content inside a data block does not execute, and the only way out is to close it with
// </script>, so without the left angle bracket there is no way at all. It is not like that when
// it is misjudged as script_comment: that route needs only * and /, and those two characters
// survive almost everywhere -- the 29 false positives on offer.cyberghostvpn.com came about
// exactly that way, where < was plainly turned into &lt;.
func TestScriptDataNeedsAngleBracket(t *testing.T) {
	cs := allowAll()
	cs.allowed['<'] = false

	if Feasible(model.CtxScriptData, 0, cs) {
		t.Error("a data block should not be judged to go through when the left angle bracket is filtered")
	}
	if got := Select(model.CtxScriptData, 0, "script", cs, 8); len(got) != 0 {
		t.Errorf("want no payload selected, got %d selected: %+v", len(got), got)
	}

	// As a control: the same character set does go through under script_comment --
	// that is exactly where the batch of High findings before the fix came from.
	if !Feasible(model.CtxScriptComment, 0, cs) {
		t.Error("control group broken: script_comment should go through under the same character set")
	}
}

// TestScriptDataPayloadClosesScriptTag checks that, when the characters are all available, the
// payload given is one that closes script.
//
// The tag name must be filled in truthfully as script: fill it in wrong and it builds
// </textarea>, which does not open this block.
func TestScriptDataPayloadClosesScriptTag(t *testing.T) {
	got := Select(model.CtxScriptData, 0, "script", allowAll(), 8)
	if len(got) == 0 {
		t.Fatal("a payload should be selectable when the characters are all available")
	}
	for _, c := range got {
		if !strings.Contains(c.Value, "</script>") {
			t.Errorf("the data block payload must close script first, got %q", c.Value)
		}
	}
}
