package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/verify"
)

// Version comparison has to swallow every form found on real pages.
//
// jQuery.fn.jquery has been seen in the wild in the shapes 3.2.1, 1.12.4-rc1, 2.1.4,
// and strict parsing would throw away chances to judge for nothing -- and failing to judge the version voids the whole gadget path.
func TestVersionBelow(t *testing.T) {
	cases := []struct {
		got, want string
		below     bool
	}{
		{"3.2.1", "3.5.0", true},
		{"3.5.0", "3.5.0", false},
		{"3.5.1", "3.5.0", false},
		{"2.1.4", "3.0.0", true},
		{"1.12.4", "3.0.0", true},
		{"1.12.4-rc1", "3.0.0", true}, // the pre-release marker must be ignored
		{"3.6.0", "3.5.0", false},
		{"3.4.9", "3.5.0", true},
		{"10.0.0", "9.0.0", false}, // cannot be compared as strings, 10 > 9
		{"9.0.0", "10.0.0", true},
		{"3", "3.5.0", true},    // the major version only
		{"3.5", "3.5.0", false}, // the missing segment is topped up with 0
	}
	for _, c := range cases {
		if got := versionBelow(c.got, c.want); got != c.below {
			t.Errorf("versionBelow(%q, %q) = %v, want %v", c.got, c.want, got, c.below)
		}
	}
}

// Never guess when the version is unknown.
//
// Better to miss a lead than to report "you have a known vulnerability" against a library whose version is unknown --
// submitting a report like that only makes the tool look irresponsible.
func TestUnknownVersionNeverMatches(t *testing.T) {
	for _, v := range []string{"", "   ", "unknown"} {
		if versionBelow(v, "3.5.0") {
			t.Errorf("version %q is unknown and should not be judged below 3.5.0", v)
		}
		if n := len(matchGadgets("jQuery", v, false)); n != 0 {
			t.Errorf("version %q is unknown and should not match any construct, got %d", v, n)
		}
	}
}

// jQuery 3.2.1 must match that pair of mXSS bugs -- this is the actual situation on the user's target.
//
// Measured: isale.land.example.com and blog.example.com both run 3.2.1,
// and the former is exactly the site where this run's one genuine finding was.
func TestRealWorldJQueryVersionMatches(t *testing.T) {
	got := matchGadgets("jQuery", "3.2.1", false)
	if len(got) == 0 {
		t.Fatal("3.2.1 should match a known construct")
	}
	var ids []string
	for _, g := range got {
		ids = append(ids, g.ID)
		if g.Payload == "" || g.Why == "" {
			t.Errorf("construct %s is missing a payload or an explanation, so a human cannot verify it once reported", g.ID)
		}
	}
	if !strings.Contains(strings.Join(ids, ","), "CVE-2020-11022") {
		t.Errorf("3.2.1 should match CVE-2020-11022, got %v", ids)
	}
	// 3.6.0 should not match that mXSS entry
	for _, g := range matchGadgets("jQuery", "3.6.0", false) {
		if strings.Contains(g.ID, "CVE-2020-11022") {
			t.Error("3.6.0 has already fixed this pair of mXSS bugs and should not match")
		}
	}
}

// There must be no crosstalk when the library name does not match.
func TestGadgetsDoNotCrossLibraries(t *testing.T) {
	for _, g := range matchGadgets("AngularJS", "1.5.0", false) {
		if g.Lib != "AngularJS" {
			t.Errorf("queried AngularJS but got a construct for %s", g.Lib)
		}
	}
	if n := len(matchGadgets("SomeUnknownLib", "1.0.0", false)); n != 0 {
		t.Errorf("a library that is not in the table should not match any construct, got %d", n)
	}
}

// The same construct leaves only one item across several pages.
//
// One jQuery gets referenced by dozens of the site's pages, and without merging the report would be all duplicates,
// with the genuinely useful item buried instead.
func TestGadgetHitsAreDeduped(t *testing.T) {
	s := New(nil, nil, nil)
	libs := []verify.LibVersion{{Name: "jQuery", Version: "3.2.1"}}
	for i := 0; i < 5; i++ {
		s.noteLibs("https://a.com/page"+string(rune('a'+i)), libs)
	}
	hits := s.Gadgets()
	seen := map[string]int{}
	for _, h := range hits {
		seen[h.ID+h.Payload]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("construct %q appeared %d times, only one item should be left", k, n)
		}
	}
}

// The ones that line up with a data flow must rank ahead of the ones where only the version matched.
//
// The two carry very different weight: a version match only says "there is a key here", while the taint really flowing into
// the sink that construct requires is what says "the lock is there". The ordering decides which one a human sees first.
func TestGadgetsWithDataflowRankFirst(t *testing.T) {
	s := New(nil, nil, nil)
	s.noteLibs("https://a.com/p1", []verify.LibVersion{{Name: "jQuery", Version: "3.2.1"}})
	s.noteLibs("https://a.com/p2", []verify.LibVersion{{Name: "AngularJS", Version: "1.5.0"}})

	// only the jQuery entry singles out a sink, so let the taint flow into the position it requires
	s.noteGadgetSink("https://a.com/p1", "jQuery.html")

	hits := s.Gadgets()
	if len(hits) < 2 {
		t.Fatalf("there should be at least two matches, got %d", len(hits))
	}
	if hits[0].ReachedSink == "" {
		t.Errorf("the one that lines up with a data flow should rank first, got %s first (no data flow lined up)", hits[0].Lib)
	}
}

// A construct that singles out no sink must not be mislabelled by a data flow.
//
// AngularJS's sandbox escape has nothing to do with any one specific sink, and labelling it "the taint flowed into jQuery.html"
// is fabricating evidence.
func TestSinklessGadgetIsNotMarkedByDataflow(t *testing.T) {
	s := New(nil, nil, nil)
	s.noteLibs("https://a.com/p", []verify.LibVersion{{Name: "AngularJS", Version: "1.5.0"}})
	s.noteGadgetSink("https://a.com/p", "jQuery.html")
	for _, h := range s.Gadgets() {
		if h.Lib == "AngularJS" && h.ReachedSink != "" {
			t.Errorf("a construct that singles out no sink should not be labelled with a data flow, got %s", h.ReachedSink)
		}
	}
}

// Constructs in the prototype-chain pollution family are reported only when this host really can be polluted.
//
// This line is necessary: the library itself has no vulnerability, it is that "read an optional parameter with no default"
// only turns into an entry point once the prototype is polluted. Without the condition, every single page that uses
// Underscore would take an item, while the vast majority of them cannot be polluted at all -- and that is pure noise.
func TestPollutionGadgetNeedsPollutedHost(t *testing.T) {
	libs := []verify.LibVersion{{Name: "Underscore", Version: "1.4.4"}}

	// pollution not confirmed: should not be reported
	clean := &Scanner{}
	clean.noteLibs("https://a.example.com/x", libs)
	for _, g := range clean.Gadgets() {
		if g.NeedsPollution {
			t.Errorf("the host was not confirmed pollutable, yet a pollution-family construct for %s was reported", g.Lib)
		}
	}

	// pollution confirmed: should be reported
	dirty := &Scanner{}
	dirty.takePollutedHost("https://a.example.com/y#__proto__[x]=1")
	dirty.noteLibs("https://a.example.com/x", libs)
	found := false
	for _, g := range dirty.Gadgets() {
		if g.NeedsPollution && strings.EqualFold(g.Lib, "Underscore") {
			found = true
			if !strings.Contains(g.Payload, "__proto__[variable]") {
				t.Errorf("the payload has no variable key: %s", g.Payload)
			}
		}
	}
	if !found {
		t.Error("the host was confirmed pollutable, yet Underscore's _.template construct was not reported")
	}
}

// The same construct must not be reported once in noteLibs and then again in Gadgets.
func TestPollutionGadgetNotReportedTwice(t *testing.T) {
	s := &Scanner{}
	s.takePollutedHost("https://a.example.com/#__proto__[x]=1")
	s.noteLibs("https://a.example.com/p", []verify.LibVersion{{Name: "Underscore", Version: "1.4.4"}})

	n := 0
	for _, g := range s.Gadgets() {
		if g.NeedsPollution {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the same pollution-family construct was reported %d times, it should be reported only once", n)
	}
}

// Constructs that need no pollution precondition are still decided on the spot -- otherwise they do not line up
// when the taint flows into a sink, and "both the key and the lock are there" is exactly where the value of this knowledge base lies.
func TestNormalGadgetStillMatchedImmediately(t *testing.T) {
	s := &Scanner{}
	s.noteLibs("https://a.example.com/p", []verify.LibVersion{{Name: "jQuery", Version: "1.11.0"}})
	if len(s.gadgetHits) == 0 {
		t.Error("a construct like jQuery's should be decided already in noteLibs, so that a later data flow can line up")
	}
}
