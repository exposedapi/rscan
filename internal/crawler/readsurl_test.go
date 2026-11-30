package crawler

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readsURL must always give the same answer as urlReadRe.MatchString.
//
// This is a pure speed-up: the criterion must not change by a single word. urlReadRe is both
// the criterion itself and the reference used here -- the pre-check can only say no, never
// yes, and what this guard watches is whether it says no to anything extra. One word missing
// from urlReadWords and a whole class of URL-reading scripts is silently skipped, and the
// symptom is "this site has few parameters", not "something went wrong".
func sameAnswer(t *testing.T, js, why string) {
	t.Helper()
	want := urlReadRe.MatchString(js)
	if got := readsURL(js); got != want {
		t.Errorf("%s: the regex says %v, the pre-check says %v\n  input: %q", why, want, got, trunc(js))
	}
}

func trunc(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func TestReadsURLMatchesRegexOnCases(t *testing.T) {
	cases := []struct{ js, why string }{
		{"", "empty input"},
		{"var a = 1;", "nothing at all"},
		{"location.hash", "the most common form"},
		{"location.search", "search"},
		{"location.href", "href"},
		{"location . hash", "spaces on both sides of the dot"},
		{"location\n.\nsearch", "newlines on both sides of the dot"},
		{"location\t.\thref", "tab"},
		{"location.pathname", "reads a different property, does not count"},
		{"mylocation.hash", "another word stuck in front counts too -- the regex has no word boundary here"},
		{"window.location.href", "with a prefix"},
		{"new URLSearchParams(x)", "literal branch"},
		{"getParameterByName('q')", "literal branch"},
		{"getUrlVar('a')", "the optional s"},
		{"getUrlVars('a')", "with the s"},
		{"getVars['q']", "getVars"},
		{"parseQuery(x)", "parseQuery"},
		{"queryString.parse(x)", "queryString"},
		{"qs.parse(x)", "qs.parse"},
		{"qs . parse(x)", "qs.parse with spaces"},
		{"tags.parse(x)", "the qs inside tags does not count -- a word character comes before it"},
		{"myqs.parse(x)", "myqs does not count"},
		{"_qs.parse(x)", "an underscore is a word character too, does not count"},
		{"a qs.parse(x)", "separated by a space, counts"},
		{"中qs.parse(x)", "a multi-byte character is not a word character, so it counts"},
		{"qs.stringify(x)", "qs reads a different method, does not count"},
		{"location", "location only, no property access"},
		{"location.", "nothing after the dot"},
		{"qs", "qs only"},
		{"locationlocation.hash", "overlapping occurrence"},
		{"qs.qs.parse(x)", "two qs in a row"},
	}
	for _, c := range cases {
		sameAnswer(t, c.js, c.why)
	}
}

// Equivalence on random input. Hand-written cases can only cover the shapes one thinks of;
// the ones nobody thinks of have to be hit by randomness.
func TestReadsURLMatchesRegexOnRandomInput(t *testing.T) {
	// the word list mixes matching items, near-misses and pure noise
	words := []string{
		"location", "hash", "search", "href", "pathname", "qs", "parse",
		"tags", "URLSearchParams", "getUrlVar", "getVars", "queryString",
		"parseQuery", "getParameterByName", "getParam", "x", "_", "9",
		".", " ", "\t", "\n", "\f", "\r", string(rune(11)), "(", ")", "'",
	}
	rng := rand.New(rand.NewSource(20260928))
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		for j := 0; j < 1+rng.Intn(8); j++ {
			b.WriteString(words[rng.Intn(len(words))])
		}
		sameAnswer(t, b.String(), "random input")
	}
}

// Equivalence on real scripts. Skip if the files cannot be read.
func TestReadsURLMatchesRegexOnRealScripts(t *testing.T) {
	dir := os.Getenv("RSCAN_FX")
	if dir == "" {
		t.Skip("RSCAN_FX not given")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	n := 0
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil || len(b) == 0 {
			continue
		}
		js := string(b)
		want := urlReadRe.MatchString(js)
		if got := readsURL(js); got != want {
			t.Errorf("%s: the regex says %v, the pre-check says %v", filepath.Base(fp), want, got)
		}
		n++
	}
	t.Logf("the answers agree on %d real files", n)
}

// urlReadWords must cover every branch of the regex.
//
// This one is a static check: if a new branch is added to the regex but the word is forgotten
// in the word list, that whole branch is silently blocked by the pre-check.
func TestEveryRegexBranchHasAWord(t *testing.T) {
	branches := map[string]string{
		"location.hash":         "location",
		"location.search":       "location",
		"location.href":         "location",
		"new URLSearchParams()": "URLSearchParams",
		"getParameterByName(x)": "getParameterByName",
		"getUrlVar(x)":          "getUrlVar",
		"getUrlVars(x)":         "getUrlVar",
		"getVars[x]":            "getVars",
		"parseQuery(x)":         "parseQuery",
		"queryString.parse(x)":  "queryString",
		"a qs.parse(x)":         "qs",
	}
	for sample, word := range branches {
		if !urlReadRe.MatchString(sample) {
			t.Fatalf("sample %q does not match the regex in the first place, this case is written wrong", sample)
		}
		found := false
		for _, w := range urlReadWords {
			if w == word {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("regex branch %q maps to the word %q, which is not in urlReadWords, this whole class will be silently blocked", sample, word)
		}
		if !readsURL(sample) {
			t.Errorf("branch %q was blocked by the pre-check", sample)
		}
	}
}
