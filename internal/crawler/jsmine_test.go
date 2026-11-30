package crawler

import (
	"strings"
	"testing"
)

func has(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// TestMinesRealWorldPattern covers the form found in the real-world case.
//
// This piece of code comes from a real site: it parses the parameters out of the full
// location.href, so a value written in the fragment is taken for query data as well, and is then
// stuffed straight into jQuery's html(). The parameter name appears only in the minified script,
// and no link on the page carries it.
func TestMinesRealWorldPattern(t *testing.T) {
	js := `
	var getVars = getUrlVars(window.location.href);
	if (typeof getVars['search_api_fulltext'] != 'undefined') {
	  $('#search-criteria').html(decodeURIComponent(getVars['search_api_fulltext']).replace(/\+/gi, ' '));
	}`
	names := MineParamNames(js)
	if !has(names, "search_api_fulltext") {
		t.Fatalf("should mine search_api_fulltext, got %v", names)
	}
}

func TestMinesCommonAccessors(t *testing.T) {
	cases := []struct {
		name string
		js   string
		want string
	}{
		{"URLSearchParams", `var p = new URLSearchParams(location.search); var v = p.get('redirect_to');`, "redirect_to"},
		{"getParameterByName", `var x = getParameterByName('return_url');`, "return_url"},
		{"bracket key access", `var q = parseQuery(location.hash)['user_input'];`, "user_input"},
		{"hash route", `var h = location.hash; var cfg = qs.parse(h); render(cfg['tab_name']);`, "tab_name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			names := MineParamNames(c.js)
			if !has(names, c.want) {
				t.Errorf("should mine %s, got %v", c.want, names)
			}
		})
	}
}

// TestIgnoresScriptsWithoutURLReads is the precision case.
//
// Without that threshold, an object key access in any piece of JS at all would become a candidate
// parameter, a large minified file could flush out hundreds of names, the handful that are
// genuinely useful would be drowned out, and the browser probe quota would be wasted away as well.
func TestIgnoresScriptsWithoutURLReads(t *testing.T) {
	js := `
	var config = {};
	config['apiTimeout'] = 3000;
	var el = data['someKey'];
	store.dispatch({type: 'INIT'});
	items['first'] = items['second'];`
	if names := MineParamNames(js); len(names) != 0 {
		t.Errorf("the script does not read a URL, no parameter should be mined, got %v", names)
	}
}

func TestFiltersNoiseKeys(t *testing.T) {
	js := `
	var v = location.search;
	var a = obj['length'], b = obj['innerHTML'], c = obj['className'];
	var d = obj['style'], e = obj['value'], f = obj['q'];`
	names := MineParamNames(js)
	for _, bad := range []string{"length", "innerHTML", "className", "style", "value"} {
		if has(names, bad) {
			t.Errorf("%q is plainly not a URL parameter and should not be mined: %v", bad, names)
		}
	}
	if !has(names, "q") {
		t.Errorf("an ordinary parameter name should be kept, got %v", names)
	}
}

func TestMinedCountIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("var h = location.hash;")
	for i := 0; i < 500; i++ {
		b.WriteString("var x = vars['param_")
		b.WriteString(strings.Repeat("a", i%20+1))
		b.WriteString("_")
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString("'];")
	}
	if n := len(MineParamNames(b.String())); n > maxMinedPerScript {
		t.Errorf("the number of parameters mined from a single script should have a cap of %d, got %d", maxMinedPerScript, n)
	}
}

func TestMinedNamesAreUnique(t *testing.T) {
	js := `var h = location.hash; var a = v['dup']; var b = v['dup']; var c = v['other'];`
	names := MineParamNames(js)
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("a duplicate parameter name appeared %q: %v", n, names)
		}
		seen[n] = true
	}
}

// TestExtractCollectsScripts verifies that both inline and external scripts are collected.
func TestExtractCollectsScripts(t *testing.T) {
	html := `<html><body>
	<script>var a = location.hash; var q = vars['inline_param'];</script>
	<script src="/static/app.js"></script>
	<script src="https://cdn.example.com/lib.js"></script>
	</body></html>`
	base := mustParse(t, "https://a.example.com/page")
	info := Extract(base, []byte(html))

	if len(info.Scripts.Inline) != 1 {
		t.Errorf("should collect 1 inline script, got %d", len(info.Scripts.Inline))
	}
	if len(info.Scripts.External) != 2 {
		t.Errorf("should collect 2 external scripts, got %v", info.Scripts.External)
	}
	if !has(MineParamNames(info.Scripts.Inline[0]), "inline_param") {
		t.Error("the parameter name in the inline script should be mineable")
	}
}
