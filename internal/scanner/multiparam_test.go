package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/detect"
	"github.com/r1s1226/rscan/internal/model"
)

// sv builds a reflection site that keeps only the given characters, used to simulate a "partly
// filtered" reflection.
func sv(ctx model.Context, keep string) *detect.Survival {
	s := &detect.Survival{
		Context:  ctx,
		Complete: true,
		Kept:     map[byte]bool{},
		Raw:      map[byte]string{},
	}
	for _, c := range detect.SpecialChars() {
		s.Raw[c] = ""
		s.Kept[c] = strings.IndexByte(keep, c) >= 0
	}
	return s
}

// The point of the union: taken on its own each one is missing characters, only together do they add up.
func TestUnionCharSetJoinsSurvivors(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=")
	b := sv(model.CtxHTMLText, ">(){};=")

	if a.Allows('>') || b.Allows('<') {
		t.Fatal("the fixture is wrong: each of the two sites should be missing one angle bracket")
	}
	u := unionCharSet{a, b}
	if !u.Allows('<', '>') {
		t.Error("the union should allow the left and the right angle bracket at the same time")
	}
	if u.Allows('~') {
		t.Error("a character neither site has should not be let through by the union")
	}
}

// The split point must leave every character of the first half to be carried by a and every character of the second half by b.
func TestSplitPointRespectsEachSideFilter(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=:-+&$* ,") // a dropped >
	b := sv(model.CtxHTMLText, ">(){};=:-+&$* ,") // b dropped <
	const p = "<svg onload=alert(1)>"

	i := splitPoint(p, a, b)
	if i <= 0 {
		t.Fatalf("%q should be splittable", p)
	}
	if !carries(p[:i], a) {
		t.Errorf("not every character of the first half %q can be delivered through a", p[:i])
	}
	if !carries(p[i:], b) {
		t.Errorf("not every character of the second half %q can be delivered through b", p[i:])
	}
	// only a can carry the left angle bracket and only b the right one, so the split point has to land between the two
	if strings.Contains(p[i:], "<") || strings.Contains(p[:i], ">") {
		t.Errorf("split point %d put the characters on the wrong sides: %q | %q", i, p[:i], p[i:])
	}
}

// With characters neither side can carry, the whole payload cannot be split, and a split must not be forced out regardless.
func TestSplitPointGivesUpWhenImpossible(t *testing.T) {
	a := sv(model.CtxHTMLText, "(){};=")
	b := sv(model.CtxHTMLText, "(){};=")
	if i := splitPoint("<svg onload=alert(1)>", a, b); i != 0 {
		t.Errorf("no split point should be given when neither side has an angle bracket, got %d", i)
	}
}

// When it cannot be split, say so honestly instead of handing out a payload that does not go through.
func TestSplitSuggestionsFallsBackHonestly(t *testing.T) {
	a := sv(model.CtxHTMLText, "(){};=")
	b := sv(model.CtxHTMLText, "(){};=")
	out := splitSuggestions([]string{"<svg onload=alert(1)>"}, a, b, "x", "y")
	if len(out) != 1 || !strings.Contains(out[0], "you must") {
		t.Errorf("a note should be given when it cannot be split, got %v", out)
	}
}

func TestSplitSuggestionsNamesBothSides(t *testing.T) {
	a := sv(model.CtxHTMLText, "<(){};=:-+&$* ,")
	b := sv(model.CtxHTMLText, ">(){};=:-+&$* ,")
	out := splitSuggestions([]string{"<svg onload=alert(1)>"}, a, b, "kw", "cat")
	if len(out) == 0 {
		t.Fatal("a usable split suggestion should be given")
	}
	if !strings.Contains(out[0], "kw=") || !strings.Contains(out[0], "cat=") {
		t.Errorf("the suggestion should name what goes into each of the two parameters, got %q", out[0])
	}
}

// Two reflections with a tag in between sit in different nodes, they cannot be joined into one payload and must be excluded.
func TestGapBetweenMeasuresRawText(t *testing.T) {
	body := "<div>AAAA中间</div><hr>BBBB</div>"
	a := comboHit{canary: "AAAA", offset: strings.Index(body, "AAAA")}
	b := comboHit{canary: "BBBB", offset: strings.Index(body, "BBBB")}

	gap := gapBetween(body, a, b)
	if gap != "中间</div><hr>" {
		t.Fatalf("the raw text in between is %q", gap)
	}
	if !strings.ContainsAny(gap, "<>") {
		t.Error("this stretch of raw text contains a tag, the verdict should exclude this combination on that basis")
	}
}

func TestGapBetweenHandlesBadOffsets(t *testing.T) {
	body := "hello"
	// must not panic when b comes before a, or when an offset is out of range
	a := comboHit{canary: "xx", offset: 4}
	b := comboHit{canary: "yy", offset: 0}
	if got := gapBetween(body, a, b); got != "" {
		t.Errorf("an empty string should be returned when the order is reversed, got %q", got)
	}
	a = comboHit{canary: "xx", offset: 99}
	b = comboHit{canary: "yy", offset: 120}
	if got := gapBetween(body, a, b); got != "" {
		t.Errorf("an empty string should be returned when the offset is out of range, got %q", got)
	}
}

// Only positions that can be assigned at the same time within one request can be combined at all;
// one that already goes through on its own should not enter the combo round either, otherwise it is reported twice along with the per-parameter round.
func TestGroupForComboFiltersCandidates(t *testing.T) {
	base := &model.Request{Method: "GET", URL: "https://a.com/s"}
	mk := func(loc model.ParamLocation, name string) *model.InjectionPoint {
		return &model.InjectionPoint{Base: base, Location: loc, Name: name}
	}
	pa, pb := mk(model.LocQuery, "a"), mk(model.LocQuery, "b")
	feasible := mk(model.LocQuery, "c")
	pathPt := mk(model.LocPath, "seg0")
	noRecon := mk(model.LocQuery, "d")

	s := &Scanner{recon: map[string]*reconInfo{}}
	s.recon[pa.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<"), feasible: false}
	s.recon[pb.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, ">"), feasible: false}
	s.recon[feasible.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<>"), feasible: true}
	s.recon[pathPt.ID()] = &reconInfo{sv: sv(model.CtxHTMLText, "<"), feasible: false}

	groups := s.groupForCombo([]*model.InjectionPoint{pa, pb, feasible, pathPt, noRecon})
	if len(groups) != 1 {
		t.Fatalf("only 1 group should be formed, got %d groups", len(groups))
	}
	if len(groups[0]) != 2 {
		t.Fatalf("the group should hold only the two parameters a and b, got %d", len(groups[0]))
	}
	for _, p := range groups[0] {
		if p.Name != "a" && p.Name != "b" {
			t.Errorf("a parameter that should not have been selected entered the group: %s", p.Name)
		}
	}
}

// A single parameter cannot make up a combination.
func TestGroupForComboNeedsTwo(t *testing.T) {
	base := &model.Request{Method: "GET", URL: "https://a.com/s"}
	p := &model.InjectionPoint{Base: base, Location: model.LocQuery, Name: "only"}
	s := &Scanner{recon: map[string]*reconInfo{
		p.ID(): {sv: sv(model.CtxHTMLText, "<"), feasible: false},
	}}
	if got := s.groupForCombo([]*model.InjectionPoint{p}); len(got) != 0 {
		t.Errorf("no group should be formed when there is only one parameter, got %d groups", len(got))
	}
}
