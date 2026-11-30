package crawler

import "strings"

// A pre-check sitting in front of the gate that precedes mining parameter names.
//
// This code came out of measurement, and the first version measured in the wrong
// direction; it is written down here so nobody walks that road a second time.
//
// Starting point: on an 8MB bundle, urlReadRe.MatchString takes 1.02 seconds --
// four hundred times slower than MinePaths (2.2ms) on the same input. Go's
// regexp is RE2, so it cannot blow up exponentially, but this rule is a chain of
// alternations with no common prefix, and the engine can only fall back to
// walking the NFA byte by byte.
//
// So the whole rule was rewritten as a hand-written strings.Index version. One
// look at the benchmark and it was the other way round:
//
//	matching input      regexp 51µs    hand-written 5.8ms
//	non-matching input  regexp 1.02s   hand-written ~3ms
//
// MatchString returns the moment it strikes the first match, so on the "match"
// side it is very fast indeed; that 1.02 seconds came from an input I
// constructed myself that contains nothing at all -- an unrepresentative worst
// case. On real scripts fourteen out of twenty files pass the gate, accounting
// for 83% of the bytes.
// In other words: the hand-written version is a negative optimisation on the
// real distribution.
//
// What is left is this compromise: the regexp is still the criterion itself, and
// only one cheap check that "can only say no, never yes" is added in front of
// it. Every branch of urlReadRe requires one of the words below to appear, so
// with not one of them present a match is impossible, and in that case there is
// no need to let the NFA walk through eight million bytes.
//
//	match      one extra scan for location (SIMD, millisecond scale), then run the regexp as usual
//	no match   eight strings.Contains calls instead of a 1.02-second NFA
//
// Neither direction gets worse.

// urlReadWords are the words each branch of urlReadRe requires for itself.
//
// One to one; leave one out and a verdict is missed:
//
//	location\s*\.\s*(hash|search|href)  ->  location
//	URLSearchParams                     ->  URLSearchParams
//	getParameterByName                  ->  getParameterByName
//	getUrlVars?                         ->  getUrlVar
//	getVars                             ->  getVars
//	parseQuery                          ->  parseQuery
//	queryString                         ->  queryString
//	\bqs\s*\.\s*parse                   ->  qs
//
// Sorted by probability of occurrence: on a match, the earlier it is struck, the
// sooner there is no need to scan further down.
var urlReadWords = []string{
	"location", "qs", "queryString", "URLSearchParams",
	"getParameterByName", "getUrlVar", "getVars", "parseQuery",
}

// readsURL reports whether a script contains any form that reads the URL.
//
// The result must be completely identical to urlReadRe.MatchString -- all this
// saves is the full-text NFA scan that was bound not to match, and not one word
// of the criterion was changed. readsurl_test.go compares them entry by entry
// against real scripts, constructed cases and twenty thousand random inputs.
func readsURL(js string) bool {
	for _, w := range urlReadWords {
		if strings.Contains(js, w) {
			return urlReadRe.MatchString(js)
		}
	}
	return false
}
