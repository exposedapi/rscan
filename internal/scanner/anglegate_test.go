package scanner

import "testing"

// The angle-bracket survival criterion.
//
// This one guards a false positive measured in the field: rossmann.de renders the search term
// into the page (the data flow really does hold, location.search flows into innerHTML), but
// strips the whole tag out before rendering -- sending rsA<rsB>rsC in, all eight reflection
// sites came back as rsArsC. The angle brackets never come out, it does not go through.
//
// The criterion must be "immediately after the taint", it cannot be "the value contains angle
// brackets": the stretch of HTML that innerHTML receives is itself full of angle brackets, so
// the latter would always be true, which amounts to no judgement at all.
func TestAngleSurvived(t *testing.T) {
	cases := []struct {
		name  string
		value string
		taint string
		want  bool
	}{
		{
			name:  "survives verbatim",
			value: `<div>search results: xq7taint<x></div>`,
			taint: "xq7taint",
			want:  true,
		},
		{
			name:  "the whole tag is stripped",
			value: `<span class="font-bold">"xq7taint"</span>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "turned into entities",
			value: `<div>xq7taint&lt;x&gt;</div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "percent-encoded",
			value: `<div>xq7taint%3Cx%3E</div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "angle brackets around but not at the probe position, cannot count as survived",
			value: `<div><b>xq7taint</b></div>`,
			taint: "xq7taint",
			want:  false,
		},
		{
			name:  "no verdict when the value has no taint",
			value: `<div>other content</div>`,
			taint: "xq7taint",
			want:  true,
		},
		{
			name:  "no verdict when there is no taint to compare against",
			value: `<div>x</div>`,
			taint: "",
			want:  true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := angleSurvived(c.value, c.taint); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// The angle-bracket gate may only gate the sinks that depend on tag injection.
//
// eval, setTimeout and the like take JS code, and rely on closing a quote; location.href and
// the like take a URL, and rely on a pseudo-protocol. Gating those on angle brackets would kill
// off real vulnerabilities -- the /dom/eval and /dom/anchor cases in the practice target are
// exactly this class.
func TestNeedsAngleOnlyCoversHTMLSinks(t *testing.T) {
	for _, s := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
		"DOMParser.parseFromString", "Range.createContextualFragment",
		"iframe.srcdoc", "jQuery.html",
	} {
		if !needsAngle(s) {
			t.Errorf("%s is a sink that depends on tag injection, it should be bound by the angle-bracket criterion", s)
		}
	}
	for _, s := range []string{
		"eval", "Function", "setTimeout", "setInterval", "jQuery.globalEval",
		"setAttribute:onerror", "a.href", "location.href", "window.open",
		"script.src", "iframe.src", "form.action",
	} {
		if needsAngle(s) {
			t.Errorf("%s is not exploited through angle brackets, it should not be bound by this criterion -- it would kill off real vulnerabilities", s)
		}
	}
}

// The probe value must start with the taint. Attribution is a substring match on the taint, and
// failing this puts it out of alignment.
func TestProbeValueKeepsTaintAsPrefix(t *testing.T) {
	sl := slot{kind: slotQuery, param: "q", taint: "xq7abc"}
	v := sl.probeValue()
	if len(v) <= len(sl.taint) || v[:len(sl.taint)] != sl.taint {
		t.Fatalf("probe value %q must start with the taint %q", v, sl.taint)
	}
	if !angleSurvived(v, sl.taint) {
		t.Error("delivered verbatim should be judged as survived")
	}
}
