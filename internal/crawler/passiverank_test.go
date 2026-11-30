package crawler

import (
	"sort"
	"strings"
	"testing"
)

// When the quota falls short, the ones kept must be those more likely to have a
// reflection.
//
// Background: measured on one research site, 2159 distinct endpoints were merged
// out, and a quota of 800 can keep only a third of them. Inside the "with
// parameters" tier the order used to be lexicographic -- which ones survive
// depends entirely on the first letter of the parameter name, which amounts to
// drawing lots by first letter. Scoring adds no requests at all, it only spends
// the same quota in the right place.
func TestSearchLikeParamsOutrankOpaqueOnes(t *testing.T) {
	if paramScore("q") <= paramScore("sessionid") {
		t.Error("a search term is far more likely to be reflected than a session identifier, so it should rank ahead of it")
	}
	if paramScore("redirect") <= paramScore("timestamp") {
		t.Error("a redirect parameter leads to URL attributes and redirect sinks, so it should rank ahead of a timestamp")
	}
	if paramScore("keyword") <= paramScore("lang") {
		t.Error("a keyword is more likely to be reflected verbatim than a language code")
	}
}

// A parameter name that cannot be recognised must not be kicked out, only ranked
// further down.
//
// This one speaks directly to the real vulnerability the user asked about in the
// first place: centerLatitude on blog.example.com, a name the site invented for
// itself, present in no list at all, and yet it really was reflected.
// The lists are only used to move names forward, never to kick them out.
func TestUnknownParamStillCounts(t *testing.T) {
	if paramScore("centerLatitude") <= 0 {
		t.Error("an unrecognised parameter name must still score positive, otherwise it is ranked behind endpoints that have no parameters")
	}
	if paramScore("centerLatitude") >= paramScore("q") {
		t.Error("an unrecognised name should not be on a level with a search term")
	}
	// only having no name at all is 0
	if paramScore("") != 0 {
		t.Error("an empty parameter name should score 0")
	}
}

// Compound URL-type parameter names must be recognisable from their suffix.
func TestURLSuffixParamsRecognised(t *testing.T) {
	for _, n := range []string{"returnUrl", "backUrl", "imgSrc", "shareLink", "callbackUri"} {
		if paramScore(n) < scoreTemplate {
			t.Errorf("%s looks like a URL-type parameter, its score is too low (%d)", n, paramScore(n))
		}
	}
}

// An endpoint's score takes the highest score among its parameters, not the sum.
//
// With a sum, an endpoint carrying ten irrelevant parameters would rank ahead of
// the one carrying q, which puts the cart entirely before the horse.
func TestEndpointScoreTakesBestParam(t *testing.T) {
	many := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	one := []string{"q"}
	if endpointScore(many) >= endpointScore(one) {
		t.Errorf("ten irrelevant parameters (%d pts) should not beat one search term (%d pts)",
			endpointScore(many), endpointScore(one))
	}
	if endpointScore(nil) != 0 {
		t.Error("an endpoint with no parameters should score 0")
	}
}

// Case and whitespace must not affect the verdict.
func TestParamScoreIsCaseInsensitive(t *testing.T) {
	for _, n := range []string{"Q", " q ", "REDIRECT", "Keyword"} {
		if paramScore(n) < scoreTemplate {
			t.Errorf("%q should be recognised, got %d pts", n, paramScore(n))
		}
	}
}

// The overall ordering must put those with parameters first, and only then look
// at relatedness.
//
// This priority must not be inverted: with no parameters there is no injection
// point, so a 0-parameter endpoint ranking ahead of one carrying q is pure waste.
func TestParamBearingStillBeatsScore(t *testing.T) {
	c := newRankTestCrawler(t)
	raw := []string{
		"https://a.example.com/noparams",
		"https://a.example.com/x?sessionid=abc",
	}
	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints < 2 {
		t.Fatalf("both endpoints should be adopted, got %d", st.Endpoints)
	}
	// the one with parameters has to rank first
	first := strings.Join(seeds[:1], "")
	if !strings.Contains(first, "sessionid") {
		t.Errorf("the endpoint with parameters should rank first, the first entry is actually %s", first)
	}
}

func newRankTestCrawler(t *testing.T) *Crawler {
	t.Helper()
	return gateCrawler(t)
}

// When the quota is eaten full, high-value endpoints must squeeze out low-value
// ones.
//
// This one is the whole point of the scoring change, and it is the only shape of
// test that can prove it useful: build a batch of endpoints that sort early
// alphabetically but whose parameters do not matter and fill the quota with them,
// then add a few that sort late alphabetically but carry a search term and a
// redirect parameter. Sorted lexicographically, not one of the latter gets in --
// measured on one research site that is exactly the situation, 2159 endpoints of
// which only 800 can be kept.
func TestValuableEndpointsSurviveTheCap(t *testing.T) {
	c := gateCrawler(t)
	c.MaxPassiveEndpoints = 50

	var raw []string
	// 60 endpoints that sort early alphabetically, with parameters that do not matter
	for i := 0; i < 60; i++ {
		raw = append(raw, fmtURL("aaa", i, "sessionid"))
	}
	// 3 endpoints that sort late alphabetically, with high-value parameters
	raw = append(raw,
		"https://a.example.com/zzz1?q=x",
		"https://a.example.com/zzz2?redirect=x",
		"https://a.example.com/zzz3?keyword=x")

	seeds, st := c.AbsorbPassive(raw)
	if st.Endpoints != 50 {
		t.Fatalf("the quota is 50, got %d adopted", st.Endpoints)
	}
	joined := strings.Join(seeds, " ")
	for _, want := range []string{"q=x", "redirect=x", "keyword=x"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the high-value endpoint %s was squeezed out by the quota -- the scoring did not take effect", want)
		}
	}
}

func fmtURL(prefix string, i int, param string) string {
	return "https://a.example.com/" + prefix + string(rune('a'+i%26)) +
		string(rune('a'+(i/26)%26)) + "?" + param + "=1"
}

// Reverse verification: sorted lexicographically, in the very same situation not
// one high-value endpoint gets in.
//
// Without this one, the test above could pass by sheer luck -- if the 60 filler
// endpoints did not fill the quota in the first place, there would be no way at
// all to see whether the scoring took effect.
func TestCapWouldDropValuableOnesWithoutScoring(t *testing.T) {
	var sigs []string
	for i := 0; i < 60; i++ {
		sigs = append(sigs, "GET a.example.com/aaa"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+" sessionid")
	}
	valuable := []string{
		"GET a.example.com/zzz1 q",
		"GET a.example.com/zzz2 redirect",
		"GET a.example.com/zzz3 keyword",
	}
	sigs = append(sigs, valuable...)
	sort.Strings(sigs) // the old behaviour: pure lexicographic order
	kept := map[string]bool{}
	for _, s := range sigs[:50] {
		kept[s] = true
	}
	for _, v := range valuable {
		if kept[v] {
			t.Fatalf("under lexicographic order %s actually made the top 50, so this case proves nothing", v)
		}
	}
}
