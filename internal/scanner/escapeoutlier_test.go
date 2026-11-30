package scanner

import (
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// mkSurvival builds one reflection site: the characters in keep survive verbatim, the rest are escaped into the form enc gives.
func mkSurvival(ctx model.Context, quote byte, keep string, enc string) *detect.Survival {
	sv := &detect.Survival{
		Context: ctx, Quote: quote, Complete: true,
		Kept: map[byte]bool{}, Raw: map[byte]string{},
	}
	for _, c := range detect.SpecialChars() {
		alive := false
		for i := 0; i < len(keep); i++ {
			if keep[i] == c {
				alive = true
				break
			}
		}
		sv.Kept[c] = alive
		if alive {
			sv.Raw[c] = string(c)
		} else {
			sv.Raw[c] = enc
		}
	}
	return sv
}

func addRecon(s *Scanner, url, param string, sv *detect.Survival, feasible bool) *model.InjectionPoint {
	p := &model.InjectionPoint{
		Base:     &model.Request{Method: "GET", URL: url},
		Location: model.LocQuery, Name: param,
	}
	s.keepRecon(p, sv, feasible)
	return p
}

// When the whole site escapes uniformly, not one outlier should be reported.
//
// This one corresponds to measured data: on toom.de all 126 reflections were percent-encoded, there
// were only two escape signatures, and not one critical character survived -- there really is
// nothing exploitable there, so reporting it would be noise.
func TestNoOutliersWhenSiteEscapesUniformly(t *testing.T) {
	s := New(nil, nil, nil)
	for i := 0; i < 50; i++ {
		// JS string context, quotes and backslashes are all percent-encoded
		sv := mkSurvival(model.CtxScriptString, 0x22, ";=:-+$,", "%22")
		addRecon(s, "https://a.com/p"+string(rune('a'+i%26)), "q", sv, false)
	}
	if got := s.EscapeOutliers(); len(got) != 0 {
		t.Errorf("when the whole site escapes uniformly not one should be reported, but %d were", len(got))
	}
}

// The minority must be picked out, and must come first.
func TestOutlierWithSurvivingQuoteIsSurfaced(t *testing.T) {
	s := New(nil, nil, nil)
	// the majority: inside a JS string the quote is encoded
	for i := 0; i < 40; i++ {
		sv := mkSurvival(model.CtxScriptString, 0x22, ";=:-+$,", "%22")
		addRecon(s, "https://a.com/normal"+string(rune('a'+i%26)), "q", sv, false)
	}
	// the minority: a JS string as well, but the double quote survived
	odd := mkSurvival(model.CtxScriptString, 0x22, "\";=:-+$,", "%22")
	oddPoint := addRecon(s, "https://a.com/legacy", "kw", odd, false)

	got := s.EscapeOutliers()
	if len(got) != 1 {
		t.Fatalf("should pick out exactly 1 outlier, got %d", len(got))
	}
	if got[0].Point.ID() != oddPoint.ID() {
		t.Errorf("the one picked out is not that minority: %s", got[0].Point.ID())
	}
	if got[0].Survived != "\"" {
		t.Errorf("the surviving critical character should be the double quote, got %q", got[0].Survived)
	}
	if got[0].SameShape != 1 {
		t.Errorf("this escape signature occurs only once site-wide, SameShape should be 1, got %d", got[0].SameShape)
	}
}

// What has already been judged exploitable should not turn up in the outlier list as well -- it has already been reported as a vulnerability.
func TestFeasiblePointsAreNotOutliers(t *testing.T) {
	s := New(nil, nil, nil)
	sv := mkSurvival(model.CtxHTMLText, 0, "<>\"'", "")
	addRecon(s, "https://a.com/x", "q", sv, true)
	if got := s.EscapeOutliers(); len(got) != 0 {
		t.Errorf("an exploitable point has already been reported as a vulnerability and should not be listed as an outlier too, got %d", len(got))
	}
}

// Critical characters must be taken per context; one set of characters cannot be used to measure them all.
//
// Inside a JS string angle brackets mean nothing -- closing the quote is the way out; measuring it
// with angle brackets classifies a whole batch of genuine leads as "no problem". The other way
// round, in HTML text the quotes do not matter either.
func TestCriticalCharsAreContextSpecific(t *testing.T) {
	cases := []struct {
		ctx   model.Context
		quote byte
		want  string
	}{
		{model.CtxHTMLText, 0, "<"},
		{model.CtxAttrDouble, 0, "\""},
		{model.CtxAttrSingle, 0, "'"},
		{model.CtxScriptString, 0x27, "'" + string(rune(0x5c))},
		{model.CtxURLAttr, 0, ":"},
		// the only way out of a regex literal is to close it with a slash -- quotes and angle brackets are no use here
		{model.CtxScriptRegex, 0, "/"},
	}
	for _, c := range cases {
		got := string(criticalChars(c.ctx, c.quote))
		if got != c.want {
			t.Errorf("the critical characters for %s are %q, want %q", c.ctx, got, c.want)
		}
	}
	// inside a JS string angle brackets should not be treated as a way out
	for _, c := range criticalChars(model.CtxScriptString, 0x22) {
		if c == '<' || c == '>' {
			t.Error("inside a JS string angle brackets are not a way out and should not count as critical characters")
		}
	}
}

// The rarer it is the earlier it ranks -- the ordering decides which one a human sees first.
func TestOutliersSortedByRarity(t *testing.T) {
	s := New(nil, nil, nil)
	// three share one signature
	for i := 0; i < 3; i++ {
		sv := mkSurvival(model.CtxAttrDouble, 0, "\"'`", "&lt;")
		addRecon(s, "https://a.com/common"+string(rune('a'+i)), "q", sv, false)
	}
	// one has another signature all to itself
	lone := mkSurvival(model.CtxAttrDouble, 0, "\"'`/", "&#60;")
	lonePoint := addRecon(s, "https://a.com/lone", "q", lone, false)

	got := s.EscapeOutliers()
	if len(got) != 4 {
		t.Fatalf("critical characters survived at all four, so all should be reported, got %d", len(got))
	}
	if got[0].Point.ID() != lonePoint.ID() {
		t.Errorf("the rarest one should rank first, got %s first (%d of the same kind)",
			got[0].Point.ID(), got[0].SameShape)
	}
}
