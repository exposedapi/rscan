package detect

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestScriptTypeDecidesExecutable covers the various forms of the type attribute.
//
// There is only one criterion: will the browser execute this block. The ones that execute are
// parsed as JS, the ones that do not are treated as data blocks.
func TestScriptTypeDecidesExecutable(t *testing.T) {
	cases := []struct {
		name string
		open string
		want model.Context
	}{
		{"no type", "<script>", model.CtxScriptBlock},
		{"empty type", "<script type=\"\">", model.CtxScriptBlock},
		{"text/javascript", "<script type=\"text/javascript\">", model.CtxScriptBlock},
		{"with a charset parameter", "<script type=\"text/javascript; charset=utf-8\">", model.CtxScriptBlock},
		{"mixed case", "<script type=\"TEXT/JavaScript\">", model.CtxScriptBlock},
		{"spaces on both sides of the value", "<script type=\" text/javascript \">", model.CtxScriptBlock},
		{"module is a module script", "<script type=\"module\">", model.CtxScriptBlock},
		{"application/javascript", "<script type=\"application/javascript\">", model.CtxScriptBlock},

		{"application/json", "<script type=\"application/json\">", model.CtxScriptData},
		{"ld+json", "<script type=\"application/ld+json\">", model.CtxScriptData},
		{"text/template", "<script type=\"text/template\">", model.CtxScriptData},
		{"single-quoted form", "<script type='application/json'>", model.CtxScriptData},
		{"unquoted form", "<script type=application/json>", model.CtxScriptData},
		{"type after other attributes", "<script id=\"state\" type=\"application/json\">", model.CtxScriptData},
		{"type before other attributes", "<script type=\"application/json\" id=\"state\">", model.CtxScriptData},
		{"a valueless attribute makes no difference", "<script defer type=\"application/json\">", model.CtxScriptData},
		// For a duplicated attribute the first one wins, consistent with the browser's lexical analysis.
		{"duplicate type takes the first", "<script type=\"application/json\" type=\"text/javascript\">", model.CtxScriptData},
		{"duplicate type reversed", "<script type=\"text/javascript\" type=\"application/json\">", model.CtxScriptBlock},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Put a foo( before the reflection site, so that an executable block lands in the
			// bare-code state and not in some other sub-state.
			body := c.open + "foo(" + mark + ")</script>"
			if got := ctxOf(t, body); got != c.want {
				t.Errorf("context verdict wrong\n  body = %s\n  want = %s\n  got  = %s", body, c.want, got)
			}
		})
	}
}

// TestJSONDataBlockIsNotScriptComment is the real false positive this fix was aimed at.
//
// offer.cyberghostvpn.com stuffs the whole page state into <script type="application/json">,
// and uses a home-made encoding that writes every quote in the JSON as &q; -- there is not a
// single real double quote in the block.
// When parsed as JS the state machine stays in the bare-code state the whole way, and then the
// double slash of https:// inside canonicalLink is taken for the start of a line comment; the
// JSON is also one whole line with no newlines, so the next few dozen KB were all judged
// script_comment, and 29 High findings suggesting closing the comment with */ were reported at
// one go -- where there is neither a comment nor any code that will execute.
func TestJSONDataBlockIsNotScriptComment(t *testing.T) {
	body := `<script id="serverApp-state" type="application/json">` +
		`{&q;canonicalLink&q;:&q;https://www.example.com/nb&q;,&q;aff_sub&q;:&q;` + mark + `&q;}` +
		`</script>`

	got := ctxOf(t, body)
	if got == model.CtxScriptComment {
		t.Fatalf("the https:// inside the JSON data block was taken for a line comment, the context was classified as %s", got)
	}
	if got != model.CtxScriptData {
		t.Errorf("want %s, got %s", model.CtxScriptData, got)
	}
}

// TestDataBlockDoesNotLeakIntoNextScript verifies that type is not carried over to the next
// script block.
//
// Without clearing it, the real bare-JS reflection after the data block would be demoted along
// with it, and a real vulnerability would be missed.
func TestDataBlockDoesNotLeakIntoNextScript(t *testing.T) {
	body := `<script type="application/json">{"a":1}</script>` +
		`<script>foo(` + mark + `)</script>`
	if got := ctxOf(t, body); got != model.CtxScriptBlock {
		t.Errorf("an ordinary script after a data block should be parsed as JS, got %s", got)
	}
}

// TestScriptStillClosesDataBlock verifies that the only way out of a data block still holds.
//
// The content in the block does not execute, but </script> can still close it early, and after
// that it is ordinary HTML --
// which is exactly why this context still needs reporting.
func TestScriptStillClosesDataBlock(t *testing.T) {
	body := `<script type="application/json">{"a":"</script><div>` + mark + `</div>"}`
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("a </script> inside a data block should terminate that block, got %s", got)
	}
}

// TestDataBlockQuotesCarryNoJSMeaning verifies that quotes inside a data block are no longer
// taken for JS string delimiters.
//
// In legal JSON the quotes come in pairs, and reading it as JS would judge the reflection site
// into script_string and then give the suggestion
// "executes without closing a quote" -- where there is no code at all that will run.
func TestDataBlockQuotesCarryNoJSMeaning(t *testing.T) {
	body := `<script type="application/ld+json">{"name":"` + mark + `"}</script>`
	if got := ctxOf(t, body); got != model.CtxScriptData {
		t.Errorf("want %s, got %s", model.CtxScriptData, got)
	}
}

// TestDataBlockReflectionKeepsScriptTagName verifies that the reflection site carries the
// script tag name.
//
// The escape payload relies on it to build </script>, and if the tag name is lost it builds the
// default </textarea> instead, which will not open this block.
func TestDataBlockReflectionKeepsScriptTagName(t *testing.T) {
	body := `<script type="application/json">{"a":"` + mark + `"}</script>`
	refs := Analyze(body, FindAll(body, mark))
	if len(refs) != 1 {
		t.Fatalf("want 1 reflection site, got %d", len(refs))
	}
	if !strings.EqualFold(refs[0].TagName, "script") {
		t.Errorf("the tag name should be script, got %q", refs[0].TagName)
	}
}
