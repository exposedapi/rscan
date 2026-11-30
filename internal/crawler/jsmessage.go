package crawler

import (
	"regexp"
	"sort"
	"strings"
)

// MessageHandler is an outline of one message event handler in a script.
//
// It is mined in order to answer a question that neither the character probe nor taint tracking can answer: does this
// page have a cross-window communication entry point, and does that entry point check the origin.
//
// A handler that checks the origin cannot be posted into from another site, and however dangerous it is it cannot be
// got through -- measured on bns.example.com, the milo.js there does exactly eval("eData=" + e.data), but in front of
// it there is a *.example.com allow-list.
// One that does not check the origin can have data posted into it by any web page, and that is a real entry point.
type MessageHandler struct {
	// ChecksOrigin means the body of the handler referenced the event's origin.
	//
	// It only looks at "whether it is referenced", it does not judge whether the judgement is correct: looking at the
	// code statically cannot determine whether an indexOf("example.com") actually blocks anything.
	// If it is referenced, it is handed to the cross-origin probe to be measured for real;
	// if it is not referenced, it can be concluded with near certainty that anyone can post into it.
	ChecksOrigin bool
	// Sinks are the dangerous sinks appearing in the body of the handler.
	Sinks []string
	// Fields are the e.data field names the handler reads.
	//
	// Real handlers often require a particular message structure (data.action == "done" and the like), and a generic
	// probe posting a string over cannot get into that branch at all, so the data flow cannot be measured.
	// Only by knowing which fields it reads can one begin to construct a message that will be caught.
	Fields []string
	// Guards are the field values required to get into the body of the handler, keyed by field name.
	//
	// It is mined because the field names alone are not enough. Real handlers are commonly written as
	// if (e.data.action !== "save") return; -- a generic probe posting a string over
	// cannot even get into that branch, and naturally none of the data flow behind it can be measured.
	// Only by knowing that action has to equal "save" can one begin to construct a message that will be caught.
	Guards map[string]string
	// Snippet is a short piece of the original text from the start of the handler, for a human to check against.
	Snippet string
}

// Risky decides whether this handler is worth singling out.
//
// The criterion is "it does not check the origin, and there is a dangerous sink in its body". Neither of the two can
// be missing: the ones that check the origin cannot be got through, and the ones with no sink are no use even when
// they are got through.
func (h MessageHandler) Risky() bool {
	return !h.ChecksOrigin && len(h.Sinks) > 0
}

// messageEntry matches the several forms a handler is installed in.
var messageEntry = regexp.MustCompile(
	`(?i)(addEventListener\s*\(\s*["']message["']|\bonmessage\s*=|attachEvent\s*\(\s*["']onmessage["'])`)

// originRef matches a reference to the event's origin.
//
// There are many forms (e.origin, event.origin, evt.origin, an origin destructured out),
// so only the word origin itself is recognised, judging "it checked" on the wide side if anything --
// the consequence of judging wide is one clue fewer reported, the consequence of judging narrow is reporting a pile
// of entry points that cannot be got through as opportunities.
var originRef = regexp.MustCompile(`(?i)\borigin\b`)

// dataField matches the e.data fields the handler reads.
var dataField = regexp.MustCompile(`(?i)\b(?:e|ev|evt|event|msg|message)\.data\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*["']([^"']{1,40})["']\s*\])`)

// guardPattern matches the two forms of "a field compared with a string literal".
//
// Both directions have to be recognised: e.data.action === "save" and "save" == e.data.action
// are both very common in minified code, the latter especially so (the so-called Yoda form).
var guardPattern = regexp.MustCompile(
	`(?:([A-Za-z_$][\w$]*)\s*[!=]==?\s*["']([^"']{1,40})["']|["']([^"']{1,40})["']\s*[!=]==?\s*(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*))`)

// msgSinks are the sinks worth watching out for in a message handler.
var msgSinks = []string{
	"eval(", "Function(", "setTimeout(", "setInterval(",
	"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
	"srcdoc", "location.href", "location.replace", "location.assign",
	"execScript(",
}

// handlerBodyLimit is how many characters to look at from the entry point onwards.
//
// No full brace balancing is done: in a minified script a handler can be nested many levels deep, balancing is easily
// led astray by the braces inside strings and regexes, and cutting a fixed length is in fact steadier than that.
// Two thousand characters is enough to cover the body of the great majority of handlers.
const handlerBodyLimit = 2000

// MineMessageHandlers mines the message event handlers out of a piece of JS.
func MineMessageHandlers(js string) []MessageHandler {
	locs := messageEntry.FindAllStringIndex(js, 40)
	if len(locs) == 0 {
		return nil
	}
	var out []MessageHandler
	for _, loc := range locs {
		end := loc[1] + handlerBodyLimit
		if end > len(js) {
			end = len(js)
		}
		body := js[loc[1]:end]

		var sinks []string
		for _, s := range msgSinks {
			if strings.Contains(body, s) {
				sinks = append(sinks, strings.TrimSuffix(s, "("))
			}
		}

		seen := map[string]bool{}
		var fields []string
		for _, m := range dataField.FindAllStringSubmatch(body, 20) {
			name := m[1]
			if name == "" {
				name = m[2]
			}
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			fields = append(fields, name)
		}
		sort.Strings(fields)

		// Read out "what the field must equal" as well.
		//
		// Only those names already confirmed to be message fields are recognised -- any random local variable in the
		// body of the handler compared with a string has nothing to do with the message structure, and taking it in
		// would only make the constructed message carry a pile of irrelevant keys.
		guards := map[string]string{}
		for _, m := range guardPattern.FindAllStringSubmatch(body, 30) {
			name, val := m[1], m[2]
			if name == "" {
				name, val = m[4], m[3]
			}
			if name == "" || val == "" || !seen[name] {
				continue
			}
			if _, dup := guards[name]; !dup {
				guards[name] = val
			}
		}

		snip := strings.TrimSpace(body)
		if len(snip) > 160 {
			snip = snip[:160]
		}
		out = append(out, MessageHandler{
			ChecksOrigin: originRef.MatchString(body),
			Sinks:        sinks,
			Fields:       fields,
			Guards:       guards,
			Snippet:      strings.Join(strings.Fields(snip), " "),
		})
	}
	return out
}

// dedupeHandlers folds them together by "origin check + sinks + fields".
//
// The same script is referenced by several pages, and without folding there would be dozens of identical clues in the
// report.
func dedupeHandlers(in []MessageHandler) []MessageHandler {
	seen := map[string]bool{}
	out := make([]MessageHandler, 0, len(in))
	for _, h := range in {
		key := strings.Join(h.Sinks, ",") + "|" + strings.Join(h.Fields, ",")
		if h.ChecksOrigin {
			key = "checked|" + key
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h)
	}
	return out
}
