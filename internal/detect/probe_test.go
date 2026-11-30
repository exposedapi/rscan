package detect

import (
	"html"
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// TestProbeRawEcho: the server reflects verbatim, so every special character should be judged
// to have survived.
func TestProbeRawEcho(t *testing.T) {
	p := NewProbe()
	body := "<html><body><div>" + p.Value + "</div></body></html>"

	res := p.Inspect(body)
	if len(res) != 1 {
		t.Fatalf("want 1 reflection site, got %d", len(res))
	}
	s := res[0]
	if !s.Complete {
		t.Fatalf("the probe slicing is incomplete, parsed so far: %q", s.KeptString())
	}
	if s.Context != model.CtxHTMLText {
		t.Errorf("the context should be HTML text, got %s", s.Context)
	}
	for _, c := range specials {
		if !s.Kept[c] {
			t.Errorf("character %q should have survived, was actually reflected as %q", string(c), s.Raw[c])
		}
	}
	if !s.Allows('<', '>', '/') {
		t.Error("Allows should return true for a verbatim reflection")
	}
}

// TestProbeHTMLEscaped: the server did standard HTML entity encoding.
// This is the most common correct protection, and the scanner must recognise it and not report
// a vulnerability.
func TestProbeHTMLEscaped(t *testing.T) {
	p := NewProbe()
	body := "<div>" + html.EscapeString(p.Value) + "</div>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("probe parsing failed: %+v", res)
	}
	s := res[0]

	// html.EscapeString handles < > & ' "
	for _, c := range []byte{'<', '>', '&', '\'', '"'} {
		if s.Kept[c] {
			t.Errorf("character %q has been entity-encoded, it should not be judged to have survived", string(c))
		}
		if s.Raw[c] == string(c) || s.Raw[c] == "" {
			t.Errorf("the reflection record for character %q is abnormal: %q", string(c), s.Raw[c])
		}
	}
	// The other characters were not encoded, so they should have survived
	for _, c := range []byte{'/', 0x5c, '(', ')', '{', '}', ';', '=', ':', '-', '+', '`'} {
		if !s.Kept[c] {
			t.Errorf("character %q was not encoded, it should be judged to have survived, got %q", string(c), s.Raw[c])
		}
	}
	if s.Allows('<') {
		t.Error("the angle bracket has been encoded, Allows must return false")
	}
	if got := s.FilteredString(); !strings.Contains(got, "&lt;") {
		t.Errorf("the filtering explanation should contain the entity-encoded result, got %q", got)
	}
}

// TestProbePartialFilter: the blacklist only deletes the angle brackets, quotes are still let
// through.
// This kind of half-hearted protection can still be broken through in an attribute context, and
// the probe must tell them apart precisely.
func TestProbePartialFilter(t *testing.T) {
	p := NewProbe()
	filtered := strings.NewReplacer("<", "", ">", "").Replace(p.Value)
	body := "<a title=\"" + filtered + "\">x</a>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("probe parsing failed: %+v", res)
	}
	s := res[0]
	if s.Context != model.CtxAttrDouble {
		t.Errorf("the context should be a double-quoted attribute, got %s", s.Context)
	}
	if s.Kept['<'] || s.Kept['>'] {
		t.Error("the angle brackets were deleted, they should not be judged to have survived")
	}
	if s.Raw['<'] != "" {
		t.Errorf("the reflection of a deleted character should be empty, got %q", s.Raw['<'])
	}
	// In an attribute context, a surviving double quote means the attribute can be escaped out of
	if !s.Kept['"'] {
		t.Error("the double quote was not filtered, it should be judged to have survived")
	}
	if !s.Allows('"', '=', '(') {
		t.Error("the quote, the equals sign and the parenthesis are all there, Allows should return true")
	}
}

// TestProbeNoReflection: the parameter has no reflection at all.
func TestProbeNoReflection(t *testing.T) {
	p := NewProbe()
	if res := p.Inspect("<html><body>nothing here</body></html>"); res != nil {
		t.Errorf("with no reflection it should return nil, got %+v", res)
	}
}

// TestProbeInScriptString: landing inside a JS string, both the context and the character
// survival have to be right.
func TestProbeInScriptString(t *testing.T) {
	p := NewProbe()
	body := "<script>var name='" + p.Value + "';</script>"

	res := p.Inspect(body)
	if len(res) != 1 || !res[0].Complete {
		t.Fatalf("probe parsing failed: %+v", res)
	}
	if res[0].Context != model.CtxScriptString {
		t.Errorf("the context should be a JS string, got %s", res[0].Context)
	}
	if !res[0].Kept['\''] {
		t.Error("the single quote was reflected verbatim, it should be judged to have survived")
	}
}

// TestProbeMultipleReflections: the same parameter is reflected several times on the page, each
// in a different context.
func TestProbeMultipleReflections(t *testing.T) {
	p := NewProbe()
	body := "<div>" + p.Value + "</div><input value=\"" + html.EscapeString(p.Value) + "\">"

	res := p.Inspect(body)
	if len(res) != 2 {
		t.Fatalf("want 2 reflection sites, got %d", len(res))
	}
	if res[0].Context != model.CtxHTMLText {
		t.Errorf("the first one should be HTML text, got %s", res[0].Context)
	}
	if res[1].Context != model.CtxAttrDouble {
		t.Errorf("the second one should be a double-quoted attribute, got %s", res[1].Context)
	}
	if !res[0].Kept['<'] {
		t.Error("the first one was not encoded, the angle bracket should have survived")
	}
	if res[1].Kept['<'] {
		t.Error("the second one was encoded, the angle bracket should not have survived")
	}
}

// TestRandTokenUnique: the tokens must all differ, otherwise the correlation of stored detection
// gets crossed.
func TestRandTokenUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		tok := RandToken(8)
		if len(tok) != 8 {
			t.Fatalf("the length should be 8, got %d", len(tok))
		}
		if seen[tok] {
			t.Fatalf("a duplicate token appeared: %s", tok)
		}
		seen[tok] = true
	}
}
