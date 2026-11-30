package scanner

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// The note for each kind of source must match that source itself and must not borrow someone else's wording.
//
// This one guards against a real embarrassment: the test used to distinguish nothing but "whether it
// is a query string", and everything else got the URL fragment wording. So a finding on a cookie
// source came out stamped with "note that a URL fragment is never sent to the server" -- a cookie is
// not in the URL at all, and the report gave itself away at a glance.
func TestSourceNoteMatchesItsSource(t *testing.T) {
	cases := []struct {
		kind    slotKind
		mustNot string
		must    string
	}{
		{slotCookie, "URL fragment", "precondition"},
		{slotStorage, "URL fragment", "precondition"},
		{slotWindowName, "URL fragment", "directly controllable"},
		{slotReferrer, "URL fragment", "directly controllable"},
		{slotPostMessage, "URL fragment", "does not check the message origin"},
		{slotFragmentWhole, "precondition", "URL fragment"},
	}
	for _, c := range cases {
		got := sourceNote(slot{kind: c.kind})
		if got == "" {
			t.Errorf("source %v has no note", c.kind)
			continue
		}
		if strings.Contains(got, c.mustNot) {
			t.Errorf("the note for source %v must not contain %q: %s", c.kind, c.mustNot, got)
		}
		if !strings.Contains(got, c.must) {
			t.Errorf("the note for source %v should contain %q: %s", c.kind, c.must, got)
		}
	}
	// a query string goes through the server, so no extra note is needed
	if sourceNote(slot{kind: slotQuery}) != "" {
		t.Error("a query string source must not have an extra note")
	}
}

// Cookie and storage class sources must not be reported as High.
//
// The missing link is real: an attacker standing on their own domain cannot write the victim's
// cookie. The scanner writes it in itself and then observes it, and there is no matching attack
// technique in the real world.
// Filing it as High gets rejected, and it also drags down the credibility of the genuine findings
// that follow.
func TestStorageSourcesCappedAtMedium(t *testing.T) {
	for _, k := range []slotKind{slotStorage, slotCookie} {
		sev := domSeverity(k, model.ConfConfirmed, "innerHTML")
		if sev == model.SevHigh || sev == model.SevCritical {
			t.Errorf("source %v must not be reported as %s -- the link of 'how the data gets written in' is missing", k, sev)
		}
		if sev == model.SevLow {
			t.Errorf("source %v held down to Low would have people skip it outright, and with that link filled in it is a real vulnerability", k)
		}
	}
}

// Sources directly controllable by the attacker are not affected by this cap.
func TestControllableSourcesKeepTheirSeverity(t *testing.T) {
	for _, k := range []slotKind{slotFragmentWhole, slotWindowName, slotReferrer, slotPostMessage} {
		if sev := domSeverity(k, model.ConfConfirmed, "innerHTML"); sev != severityFor(model.KindDOM, model.ConfConfirmed) {
			t.Errorf("source %v is directly controllable by the attacker and must not be downgraded, got %s", k, sev)
		}
	}
}

// Sinks that cannot execute code are Low across the board, and the wording must make clear that it is not XSS.
//
// This one was bought with a false positive, and it is the second time for the same fault: on the
// Reflected side, because only the attribute name was looked at and not the element, <img src> had
// already been reported as a High "the javascript: pseudo-protocol can be used";
// the DOM side is a separate body of code and was not changed along with it at the time, so we fell
// for it a second time -- measured on cafe.example.com/common/storyphoto/viewer.html,
// location.search:src -> img.src was reported as a Medium DOM XSS.
//
// That page is 669 bytes in total, and what it does is viewer.src = decodeURIComponent(srcName).
// javascript: does not execute in img.src, and an attribute assignment has no syntactic position to
// break out of.
func TestNonExecutingDOMSinksAreLowSeverity(t *testing.T) {
	for _, sink := range []string{"img.src", "object.data"} {
		for _, conf := range []model.Confidence{
			model.ConfConfirmed, model.ConfInjectable, model.ConfProbable,
		} {
			if sev := domSeverity(slotQuery, conf, sink); sev != model.SevLow {
				t.Errorf("%s cannot execute code and should be judged Low, at confidence %s got %s", sink, conf, sev)
			}
		}
		rem := domRemediation(sink)
		if !strings.Contains(rem, "is not XSS") {
			t.Errorf("the remediation advice for %s does not make clear it is not XSS -- written up as XSS someone files a report and gets it rejected: %s", sink, rem)
		}
	}
}

// Sinks that really can execute must not be caught in the crossfire.
//
// script.src especially needs watching: assigning a URL to it really does load and execute that
// code, which is a completely different matter from img.src, so they must not be downgraded together
// just because both names contain src.
func TestExecutingDOMSinksKeepTheirSeverity(t *testing.T) {
	for _, sink := range []string{
		"innerHTML", "outerHTML", "document.write", "eval", "Function",
		"setTimeout", "iframe.srcdoc", "iframe.src", "a.href",
		"form.action", "script.src", "location.href", "insertAdjacentHTML",
	} {
		want := severityFor(model.KindDOM, model.ConfConfirmed)
		if sev := domSeverity(slotQuery, model.ConfConfirmed, sink); sev != want {
			t.Errorf("%s can execute code and must not be downgraded: got %s, want %s", sink, sev, want)
		}
	}
}
