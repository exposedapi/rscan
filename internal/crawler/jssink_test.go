package crawler

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keysOf(hits []GadgetRead) []string {
	var out []string
	for _, h := range hits {
		out = append(out, h.Key)
	}
	return out
}

func hasKey(hits []GadgetRead, want string) bool {
	for _, h := range hits {
		if h.Key == want {
			return true
		}
	}
	return false
}

// The underscore one, carried over verbatim.
//
// This is the link, found on post.ch on 2026-09-27, in the chain from "the prototype is
// pollutable" to "arbitrary code execution": settings.variable reads a polluted value along the
// prototype chain and goes verbatim into new Function's argument list.
// Back then it was found by reading a megabyte of bundled output by hand; now it must be found
// automatically.
const underscoreTemplateSnippet = `
	_.template = function(text, data, settings) {
		var render;
		settings = _.defaults({}, settings, _.templateSettings);
		var source = "__p+='";
		if (!settings.variable) source = 'with(obj||{}){\n' + source + '}\n';
		try {
			render = new Function(settings.variable || 'obj', '_', source);
		} catch (e) {
			throw e;
		}
	};`

func TestFindsUnderscoreTemplateGadget(t *testing.T) {
	hits := MineGadgetReads(underscoreTemplateSnippet)
	if !hasKey(hits, "variable") {
		t.Fatalf("did not find the settings.variable gadget, got matches %v", keysOf(hits))
	}
	for _, h := range hits {
		if h.Key == "variable" {
			if h.Sink != "new Function" {
				t.Errorf("sink should be new Function, got %s", h.Sink)
			}
			if !strings.Contains(h.Expr, "settings") {
				t.Errorf("read expression is wrong: %s", h.Expr)
			}
		}
	}
}

// A key that has a default value set is not a gadget -- an own property beats the prototype,
// pollution cannot push it aside.
//
// The counter-example is taken from real code: PepperShop.config['shopWebrootPath'] looks like a
// gadget, but in practice it is an own property (value "/") that pollution cannot change. The
// criterion must be able to rule this kind out, otherwise every place that reads a config would
// get a finding of its own.
func TestAssignedKeyIsNotAGadget(t *testing.T) {
	js := `
		var defaults = { customError: "", variable: "obj" };
		function render(options) {
			el.innerHTML = options.customError;
			return new Function(options.variable, "_", src);
		}`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("both keys are set in the defaults, they should not be reported, got %v", keysOf(hits))
	}
}

// Properties of host objects cannot be polluted.
//
// In practice setTimeout(arguments.callee, 10) in post.ch's main.js gets misjudged;
// without ruling it out, every script that uses this old style would get a finding of its own.
func TestHostObjectPropsAreNotGadgets(t *testing.T) {
	js := `
		setTimeout(arguments.callee, 10);
		eval(window.somethingNeverSet);
		el.innerHTML = document.neverSetEither;
		var x = new Function(this.alsoNeverSet);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("properties of host objects should not be reported, got %v", keysOf(hits))
	}
}

// Literals and local variables are not affected by the prototype chain, they should not be reported.
func TestLiteralsAndLocalsAreNotGadgets(t *testing.T) {
	js := `
		el.innerHTML = "<b>hi</b>";
		eval("1+1");
		var localThing = getStuff();
		document.write(localThing);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("literals and local variables should not be reported, got %v", keysOf(hits))
	}
}

// Common property names are not reported -- they are everywhere in any script, and reporting
// them would bury the real one.
func TestCommonPropsAreFiltered(t *testing.T) {
	js := `
		el.innerHTML = resp.data;
		el.innerHTML = item.value;
		el.innerHTML = node.textContent;
		eval(cfg.url);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("common property names should not be reported, got %v", keysOf(hits))
	}
}

// Every kind of sink must be recognised.
func TestAllSinkKindsAreDetected(t *testing.T) {
	cases := map[string]string{
		"new Function":       `new Function(opts.zzqA, "_", s)`,
		"eval":               `eval(opts.zzqB)`,
		"innerHTML":          `el.innerHTML = opts.zzqC`,
		"jQuery.html":        `$(el).html(opts.zzqD)`,
		"document.write":     `document.write(opts.zzqE)`,
		"insertAdjacentHTML": `el.insertAdjacentHTML("beforeend", opts.zzqF)`,
	}
	for wantSink, js := range cases {
		hits := MineGadgetReads(js)
		if len(hits) == 0 {
			t.Errorf("%s was not recognised: %s", wantSink, js)
			continue
		}
		if hits[0].Sink != wantSink {
			t.Errorf("%s was recognised as %s", wantSink, hits[0].Sink)
		}
	}
}

// The square-bracket form must be recognised too.
func TestBracketNotationIsDetected(t *testing.T) {
	js := `el.innerHTML = settings["zzqNeverSet"];`
	hits := MineGadgetReads(js)
	if !hasKey(hits, "zzqNeverSet") {
		t.Errorf("the square-bracket form was not recognised, got %v", keysOf(hits))
	}
}

// The same place must not be reported twice.
func TestDuplicateReadsAreFolded(t *testing.T) {
	js := strings.Repeat(`new Function(opts.zzqSame, "_", s);`+"\n", 20)
	if n := len(MineGadgetReads(js)); n != 1 {
		t.Errorf("the same read was reported %d times, it should be reported only once", n)
	}
}

// A single script must have a cap. Matches should be rare to begin with, and a script that spits
// out dozens of them means the criterion is broken; truncating then is better than letting it run
// -- the noise would bury the real one.
func TestPerScriptCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString("new Function(opts.zzq" + string(rune('a'+i%26)) + string(rune('0'+i/26)) + ", \"_\", s);\n")
	}
	if n := len(MineGadgetReads(b.String())); n > maxGadgetReadsPerScript {
		t.Errorf("reported %d, over the cap %d", n, maxGadgetReadsPerScript)
	}
}

// Empty input must not crash.
func TestEmptyInput(t *testing.T) {
	if hits := MineGadgetReads(""); len(hits) != 0 {
		t.Errorf("empty input should return empty, got %d", len(hits))
	}
}

// Signal-to-noise ratio on a real bundle.
//
// In practice post.ch's main.js (1.17 MB) yields only two, both genuine gadget candidates:
// settings.variable (proven exploitable) and options.customError.
// This guard watches for "do not degenerate into a noise machine" -- a megabyte of code that
// spits out dozens of them is as good as useless.
func TestSignalToNoiseOnBundleSizedInput(t *testing.T) {
	// build a "bundle" with normal code density, but with no gadget
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		b.WriteString(`function f` + string(rune('a'+i%26)) + `(a,b){var o={name:a,value:b};` +
			`el.innerHTML=o.name;$(x).html(o.value);return o;}` + "\n")
	}
	hits := MineGadgetReads(b.String())
	if len(hits) != 0 {
		t.Errorf("normal code should not produce matches, got %d: %v", len(hits), keysOf(hits))
	}
}

// gadgetReadsEager is the form from before the refactor, kept verbatim as a reference.
//
// It computes assignedKeys unconditionally first and runs every rule. The new form defers
// assignedKeys until there really is a candidate match, and adds a "required literal" pre-check
// to every rule -- both places can only run less, never report less. This function exists to
// prove that sentence.
func gadgetReadsEager(js string) []GadgetRead {
	if len(js) == 0 {
		return nil
	}
	assigned := assignedKeys(js)
	seen := map[string]bool{}
	var out []GadgetRead
	for _, s := range gadgetSinks {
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
			if key == "" || builtinProps[key] || assigned[key] {
				continue
			}
			if nonPollutableBases[baseOf(expr)] {
				continue
			}
			sig := s.Name + "|" + expr
			if seen[sig] {
				continue
			}
			seen[sig] = true
			out = append(out, GadgetRead{
				Sink: s.Name, Expr: expr, Key: key,
				Snippet: snippetAround(js, m[0], m[1]),
			})
		}
	}
	return out
}

func sameGadgets(t *testing.T, js, why string) {
	t.Helper()
	want, got := gadgetReadsEager(js), MineGadgetReads(js)
	if len(want) != len(got) {
		t.Errorf("%s: old form %d, new form %d\n  old %v\n  new %v",
			why, len(want), len(got), keysOf(want), keysOf(got))
		return
	}
	for i := range want {
		if want[i] != got[i] {
			t.Errorf("%s: entry %d differs\n  old %+v\n  new %+v", why, i+1, want[i], got[i])
		}
	}
}

// Equivalence on constructed cases.
func TestGadgetRefactorMatchesEagerOnCases(t *testing.T) {
	for _, c := range []struct{ js, why string }{
		{"", "empty input"},
		{"var a = 1;", "nothing at all"},
		{underscoreTemplateSnippet, "the real underscore gadget"},
		{`new Function(opts.zzqA, "_", s)`, "new Function"},
		{`eval(opts.zzqB)`, "eval"},
		{`el.innerHTML = opts.zzqC`, "innerHTML"},
		{`$(el).html(opts.zzqD)`, "jQuery.html"},
		{`document.write(opts.zzqE)`, "document.write"},
		{`el.insertAdjacentHTML("beforeend", opts.zzqF)`, "insertAdjacentHTML"},
		{`setTimeout(arguments.callee, 10)`, "host object"},
		{`var d={variable:1}; new Function(d.variable)`, "a key that was assigned"},
		{`el.innerHTML = "<b>x</b>"`, "literal"},
		{`el.innerHTML = resp.data`, "common property name"},
		{`el.innerHTML = settings["zzqNeverSet"]`, "square brackets"},
		{`Function; eval; innerHTML; .html; document.write; insertAdjacentHTML`, "only literals, no call"},
		{strings.Repeat(`new Function(opts.zzqSame, "_", s);`+"\n", 20), "duplicate match"},
	} {
		sameGadgets(t, c.js, c.why)
	}
}

// Equivalence on random input.
func TestGadgetRefactorMatchesEagerOnRandomInput(t *testing.T) {
	words := []string{
		"new ", "Function", "eval", "setTimeout", "innerHTML", ".html",
		"document.write", "insertAdjacentHTML", "(", ")", ",", "=", ";",
		"opts", "settings", ".", "zzqA", "zzqB", "variable", "data", "name",
		"arguments", "callee", "window", "this", `"`, `'`, "[", "]", " ", "\n",
		"var ", "function ", ":", "{", "}",
	}
	rng := rand.New(rand.NewSource(20260928))
	for i := 0; i < 8000; i++ {
		var b strings.Builder
		for j := 0; j < 1+rng.Intn(14); j++ {
			b.WriteString(words[rng.Intn(len(words))])
		}
		sameGadgets(t, b.String(), "random input")
	}
}

// Equivalence on real scripts.
func TestGadgetRefactorMatchesEagerOnRealScripts(t *testing.T) {
	dir := os.Getenv("RSCAN_FX")
	if dir == "" {
		t.Skip("RSCAN_FX not given")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	n, hits := 0, 0
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil || len(b) == 0 {
			continue
		}
		sameGadgets(t, string(b), filepath.Base(fp))
		hits += len(MineGadgetReads(string(b)))
		n++
	}
	t.Logf("the answers are identical on %d real files, %d matches in total", n, hits)
}

// Every rule's required literal must really be required.
//
// One wrong character in Need and that rule is silently switched off by the pre-check --
// what shows up is "this site has no gadget", not "something went wrong".
func TestEverySinkNeedIsActuallyRequired(t *testing.T) {
	samples := map[string]string{
		"new Function":       `new Function(opts.zzqA, "_", s)`,
		"eval":               `eval(opts.zzqB)`,
		"setTimeout":         `setTimeout(opts.zzqG, 10)`,
		"innerHTML":          `el.innerHTML = opts.zzqC`,
		"jQuery.html":        `$(el).html(opts.zzqD)`,
		"document.write":     `document.write(opts.zzqE)`,
		"insertAdjacentHTML": `el.insertAdjacentHTML("beforeend", opts.zzqF)`,
	}
	for _, s := range gadgetSinks {
		sample, ok := samples[s.Name]
		if !ok {
			t.Errorf("rule %s has no matching sample, this case needs topping up", s.Name)
			continue
		}
		if !s.Re.MatchString(sample) {
			t.Errorf("sample %q does not match %s in the first place, the case is written wrong", sample, s.Name)
			continue
		}
		if !strings.Contains(sample, s.Need) {
			t.Errorf("%s: the required literal %q is in no sample that does match, this rule will be silently switched off",
				s.Name, s.Need)
		}
	}
}
