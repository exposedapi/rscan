package scanner

import "strings"

// angleProbe is the harmless characters sent out right behind the taint.
//
// Only three characters, with no tag name, event handler or protocol prefix in it -- a WAF
// will not take it for an attack signature, but it is enough to answer the one question that
// matters: do angle brackets survive at all.
//
// This is the same approach the Reflected line uses (harmless-character probing), it is just
// that the DOM side had been missing it all along.
const angleProbe = "<x>"

// htmlSinks are the sinks that can only be exploited with angle brackets.
//
// Only these are bound by angle-bracket survival. eval, setTimeout and the like take JS code,
// and rely on closing a quote; location.href and the like take a URL, and rely on a
// pseudo-protocol -- gating those on angle brackets would kill off real vulnerabilities.
var htmlSinks = map[string]bool{
	"innerHTML": true, "outerHTML": true, "insertAdjacentHTML": true,
	"document.write": true, "document.writeln": true,
	// The Range sink is spelled the way internal/verify/hook.go reports it, which is the bare
	// method name: wrapFn(Range.prototype, "createContextualFragment", "createContextualFragment", 0).
	// It used to be keyed "Range.createContextualFragment", which no label ever matches, so this
	// entry was dead -- the sink fell through to the generic payload tail with no quote breakout,
	// and needsAngle was false for it so the angle-bracket gate never applied either.
	"DOMParser.parseFromString": true, "createContextualFragment": true,
	"iframe.srcdoc": true, "setAttribute:srcdoc": true, "setHTML": true,
	"shadowRoot.innerHTML": true,
	"jQuery.html":          true, "jQuery.append": true, "jQuery.prepend": true,
	"jQuery.before": true, "jQuery.after": true, "jQuery.replaceWith": true,
	"jQuery.wrap": true, "jQuery.parseHTML": true,
}

// angleSurvived decides whether the opening angle bracket behind the taint reached the sink
// verbatim.
//
// The criterion is "immediately after the taint" and not "the value contains angle brackets":
// the stretch of HTML that innerHTML receives is itself full of angle brackets, so merely
// looking at whether any are present would always be true.
//
// This criterion targets a class of false positive measured in the field: the application
// renders the search term into the page (the data flow really does hold), but strips the whole
// tag out before rendering. Measured on rossmann.de, sending rsA<rsB>rsC in, all eight
// reflection sites came back as rsArsC -- the angle brackets went away together with the
// content between them, and it does not go through at all.
func angleSurvived(sinkValue, taint string) bool {
	if taint == "" {
		return true // with no taint to compare against, make no judgement; leave it to the confirmation step later
	}
	i := strings.Index(sinkValue, taint)
	if i < 0 {
		return true
	}
	// To recognise "this is the angle bracket we sent in", compare it together with the marker
	// that follows. Looking only at whether the character immediately following is an angle
	// bracket is not enough -- the page's own tag may happen to follow right there (inside
	// <b>taint</b>, for instance, what follows immediately is </b>), and that would mistake a
	// cleanly stripped case for survival. There is a unit test for this.
	//
	// Compare only as far as the opening angle bracket plus the marker, and do not require the
	// closing angle bracket: some applications eat only the closing angle bracket, and in that
	// case this left-hand half may still be of use for exploitation.
	return strings.HasPrefix(sinkValue[i+len(taint):], angleProbe[:2])
}

// needsAngle decides whether this sink absolutely requires angle brackets.
func needsAngle(sink string) bool { return htmlSinks[sink] }
