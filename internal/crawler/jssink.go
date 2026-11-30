package crawler

import (
	"regexp"
	"strings"
)

// Mining dangerous data flows out of scripts that have already been downloaded.
//
// What this piece makes up for is a structural hole: script mining originally mined nothing but
// "more URLs" -- parameter names, paths, endpoints, front-end routes, lazy chunks -- reading
// hundreds of scripts through while being blind to the dangerous sinks sitting there in plain
// sight in the code. The bytes are already in hand; not one more request has to be sent.
//
// How big the hole is was measured. On 2026-09-27, mining post.ch's prototype pollution by hand,
// getting from the primitive to real code execution relied entirely on reading scripts the scanner
// had **already downloaded**:
//
//	underscore's     new Function(settings.variable || 'obj', ...)
//	the shop's       $where.empty().html(what)
//	the framework's  $('#' + url.fparam('flyout')).html()
//
// All three were lying there in the JS that had been downloaded, and the scanner pulled nothing
// but URLs out of those files.
//
// Only one class is mined here, but the most valuable class: **read an optional parameter that is
// never assigned, and that value then flows into a dangerous sink**. This is precisely the link in
// the chain that turns prototype pollution from a "primitive" into "arbitrary code execution" --
// the library itself has no vulnerability, it is that "read a key with no default" became an entry
// point once the prototype was polluted.
//
// Why only this class: the other patterns are too noisy. Any bundle artifact at all holds
// thousands of .html() calls, and reporting them all is worse than reporting none. Whereas "a key
// that is never assigned" is a very strong filter -- normal code reads the options it has set
// itself, and reading a key that is set nowhere at all is unusual in itself.

// gadgetSinks holds the sinks worth chasing.
//
// The first two are code execution, the rest are HTML injection. All of them require the argument
// to be "a read of some object's property"; a literal or a local variable does not count -- those
// are not affected by the prototype chain.
//
// Need is the literal this rule requires. If the whole script does not even hold that word, the
// regex cannot possibly match, and there is no need to walk the NFA over several megabytes. This is
// a check that can only say no, never yes, and not one word of the criteria changed.
var gadgetSinks = []struct {
	Name string
	Need string
	Re   *regexp.Regexp
}{
	{"new Function", "Function", regexp.MustCompile(`new\s+Function\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"eval", "eval", regexp.MustCompile(`\beval\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"setTimeout", "setTimeout", regexp.MustCompile(`\bsetTimeout\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)\s*,`)},
	{"innerHTML", "innerHTML", regexp.MustCompile(`\.innerHTML\s*=\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"jQuery.html", ".html", regexp.MustCompile(`\.html\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)\s*\)`)},
	{"document.write", "document.write", regexp.MustCompile(`document\.write(?:ln)?\s*\(\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
	{"insertAdjacentHTML", "insertAdjacentHTML", regexp.MustCompile(`\.insertAdjacentHTML\s*\([^,]{1,30},\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\s*["'][^"']{1,40}["']\s*\])+)`)},
}

// tailKeyRe takes the last key name out of a.b.c or a["b"].
var tailKeyRe = regexp.MustCompile(`(?:\.([A-Za-z_$][\w$]*)|\[\s*["']([^"']{1,40})["']\s*\])\s*$`)

// builtinProps holds the property names not worth reporting.
//
// These are either built into the host environment (prototype pollution cannot cover them over) or
// everywhere in any code at all. Without excluding them, every bundle artifact would spit out
// hundreds of pieces of noise, and the noise would bury the real one -- which is worse than
// reporting none.
var builtinProps = map[string]bool{
	"length": true, "value": true, "name": true, "type": true, "id": true,
	"src": true, "href": true, "text": true, "html": true, "data": true,
	"style": true, "class": true, "className": true, "title": true,
	"innerHTML": true, "outerHTML": true, "textContent": true,
	"nodeType": true, "nodeName": true, "parentNode": true, "childNodes": true,
	"prototype": true, "constructor": true, "__proto__": true,
	"result": true, "response": true, "responseText": true, "status": true,
	"message": true, "target": true, "currentTarget": true, "detail": true,
	"prop": true, "props": true, "state": true, "ref": true, "key": true,
	"url": true, "path": true, "body": true, "head": true, "content": true,
}

// nonPollutableBases holds the host objects whose "properties, when read, are not affected by
// prototype pollution".
//
// The properties of these objects are either built into the engine (arguments.callee,
// this.constructor) or provided by the host environment (window, document, location). Prototype
// pollution cannot cover them over, so reporting them is nothing but noise -- measured on post.ch's
// main.js, without excluding them setTimeout(arguments.callee, 10) would be misjudged as a gadget.
var nonPollutableBases = map[string]bool{
	"arguments": true, "this": true, "window": true, "document": true,
	"location": true, "navigator": true, "console": true, "Math": true,
	"JSON": true, "Object": true, "Array": true, "String": true,
	"self": true, "top": true, "parent": true, "globalThis": true,
}

// baseOf takes the root object name out of a read expression, for example settings.variable -> settings.
func baseOf(expr string) string {
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == '.' || c == '[' {
			return expr[:i]
		}
	}
	return expr
}

// GadgetRead is one place that "reads a property that is never assigned, and that value flows into
// a dangerous sink".
type GadgetRead struct {
	// Sink is the sink's name, for example new Function.
	Sink string
	// Expr is the read expression as written, for example settings.variable.
	Expr string
	// Key is the name of the property being read, for example variable. It is exactly what
	// prototype pollution has to poison.
	Key string
	// Snippet is the context of where it appears, to be shown to a person in the report.
	Snippet string
}

// assignedKeys collects every property name in the script that "has had a value assigned to it".
//
// All three forms count: the key: of an object literal, the dot assignment .key =, and the bracket
// assignment ["key"] =. Better to collect too many than too few -- collecting too few would report
// normal code as a gadget by mistake, and a false positive is fatal in this project.
func assignedKeys(js string) map[string]bool {
	out := map[string]bool{}
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*:`),                  // {key: value}
		regexp.MustCompile(`\.([A-Za-z_$][\w$]*)\s*=[^=]`),            // obj.key = v
		regexp.MustCompile(`\[\s*["']([^"']{1,40})["']\s*\]\s*=[^=]`), // obj["key"] = v
		regexp.MustCompile(`["']([^"']{1,40})["']\s*:`),               // {"key": value}
		regexp.MustCompile(`\bvar\s+([A-Za-z_$][\w$]*)`),              // var key
		regexp.MustCompile(`\bfunction\s+([A-Za-z_$][\w$]*)`),         // function key
	} {
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			if m[1] != "" {
				out[m[1]] = true
			}
		}
	}
	return out
}

// maxGadgetReadsPerScript limits how many entries a single script may report at most.
//
// Eight. Matches of this class should be very rare in the first place -- a script spitting out
// dozens of them means something is wrong with the criteria, and at that point truncating is better
// than letting it run: the noise would bury the real one.
const maxGadgetReadsPerScript = 8

// MineGadgetReads mines the places that "read a property that is never assigned, and that value
// flows into a dangerous sink".
//
// Two criteria, neither dispensable:
//
//	first, the value flows into a dangerous sink (code execution or HTML injection);
//	second, this property name is never assigned a value anywhere in the whole script.
//
// The second is the crucial noise reducer. Normal code reads the options it has set itself; reading
// a key that is set nowhere at all means "unset is undefined, take the default branch" -- and once
// the prototype is polluted, what is read at that position is the attacker's value.
//
// Measured on underscore 1.4.4: it matches new Function(settings.variable...), and the key variable
// really is never once assigned anywhere in the whole of underscore -- precisely the link in the
// chain that got from the pollution primitive to arbitrary code execution on post.ch on 2026-09-27.
func MineGadgetReads(js string) []GadgetRead {
	if len(js) == 0 {
		return nil
	}

	// assignedKeys has to run six regexes over the whole script, which is the most expensive thing
	// here.
	//
	// It used to run first unconditionally, even when the script held not one dangerous sink -- and
	// the vast majority of scripts are exactly like that. Measured on a real corpus: the whole
	// mining pass took 218 ms/MB, the most expensive item of all the mining.
	//
	// Changed to compute it only when it is used. Not one word of the result changes: assigned is
	// used only to filter matches, and with no match there is nothing to filter.
	var assigned map[string]bool
	assignedFor := func() map[string]bool {
		if assigned == nil {
			assigned = assignedKeys(js)
		}
		return assigned
	}

	seen := map[string]bool{}
	var out []GadgetRead
	for _, s := range gadgetSinks {
		// Not even the required word is present, so the regex cannot match
		if !strings.Contains(js, s.Need) {
			continue
		}
		for _, m := range s.Re.FindAllStringSubmatchIndex(js, -1) {
			if len(out) >= maxGadgetReadsPerScript {
				return out
			}
			expr := js[m[2]:m[3]]
			km := tailKeyRe.FindStringSubmatch(expr)
			if km == nil {
				continue
			}
			key := km[1]
			if key == "" {
				key = km[2]
			}
			if key == "" || builtinProps[key] {
				continue
			}
			if assignedFor()[key] {
				continue
			}
			if nonPollutableBases[baseOf(expr)] {
				continue // a host object's properties cannot be polluted
			}
			sig := s.Name + "|" + expr
			if seen[sig] {
				continue
			}
			seen[sig] = true
			out = append(out, GadgetRead{
				Sink:    s.Name,
				Expr:    expr,
				Key:     key,
				Snippet: snippetAround(js, m[0], m[1]),
			})
		}
	}
	return out
}

// snippetAround takes a short piece of the original text around the match position.
func snippetAround(js string, from, to int) string {
	lo := from - 60
	if lo < 0 {
		lo = 0
	}
	hi := to + 60
	if hi > len(js) {
		hi = len(js)
	}
	s := strings.Join(strings.Fields(js[lo:hi]), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// dedupeGadgetReads merges by sink + read expression.
//
// One bundle artifact is referenced by dozens of pages, and without merging the same place would be
// reported dozens of times.
func dedupeGadgetReads(in []GadgetRead) []GadgetRead {
	seen := map[string]bool{}
	out := make([]GadgetRead, 0, len(in))
	for _, g := range in {
		k := g.Sink + "|" + g.Expr
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, g)
	}
	return out
}
