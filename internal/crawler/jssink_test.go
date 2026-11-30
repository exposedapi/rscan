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

// underscore 的那条, 原样搬过来。
//
// 这是 2026-09-27 在 post.ch 上从"原型可污染"走到"任意代码执行"的那一环:
// settings.variable 沿原型链读到污染值, 原样进了 new Function 的参数列表。
// 当时是手工读了一兆的打包产物才找到的, 现在必须能自动找出来。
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
		t.Fatalf("没找到 settings.variable 这条 gadget, 实际命中 %v", keysOf(hits))
	}
	for _, h := range hits {
		if h.Key == "variable" {
			if h.Sink != "new Function" {
				t.Errorf("接收点应是 new Function, 实际 %s", h.Sink)
			}
			if !strings.Contains(h.Expr, "settings") {
				t.Errorf("读取表达式不对: %s", h.Expr)
			}
		}
	}
}

// 设过默认值的键不算 gadget —— 自有属性压过原型, 污染顶不掉它。
//
// 反例取自真实代码: PepperShop.config['shopWebrootPath'] 看着像 gadget,
// 实测它是自有属性 (值 "/"), 污染改不动。判据必须能把这种排除掉,
// 否则每个读配置的地方都会挨一条。
func TestAssignedKeyIsNotAGadget(t *testing.T) {
	js := `
		var defaults = { customError: "", variable: "obj" };
		function render(options) {
			el.innerHTML = options.customError;
			return new Function(options.variable, "_", src);
		}`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("这两个键都在默认值里设过, 不该报, 实际 %v", keysOf(hits))
	}
}

// 宿主对象的属性污染不了。
//
// 实测 post.ch 的 main.js 里 setTimeout(arguments.callee, 10) 会被误判,
// 不排掉的话每个用了这种老写法的脚本都会挨一条。
func TestHostObjectPropsAreNotGadgets(t *testing.T) {
	js := `
		setTimeout(arguments.callee, 10);
		eval(window.somethingNeverSet);
		el.innerHTML = document.neverSetEither;
		var x = new Function(this.alsoNeverSet);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("宿主对象的属性不该报, 实际 %v", keysOf(hits))
	}
}

// 字面量和局部变量不受原型链影响, 不该报。
func TestLiteralsAndLocalsAreNotGadgets(t *testing.T) {
	js := `
		el.innerHTML = "<b>hi</b>";
		eval("1+1");
		var localThing = getStuff();
		document.write(localThing);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("字面量和局部变量不该报, 实际 %v", keysOf(hits))
	}
}

// 常见属性名不报 —— 它们在任何脚本里都遍地都是, 报出来会把真的那条埋掉。
func TestCommonPropsAreFiltered(t *testing.T) {
	js := `
		el.innerHTML = resp.data;
		el.innerHTML = item.value;
		el.innerHTML = node.textContent;
		eval(cfg.url);`
	if hits := MineGadgetReads(js); len(hits) != 0 {
		t.Errorf("常见属性名不该报, 实际 %v", keysOf(hits))
	}
}

// 各类接收点都要认得。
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
			t.Errorf("%s 没被认出来: %s", wantSink, js)
			continue
		}
		if hits[0].Sink != wantSink {
			t.Errorf("%s 被认成了 %s", wantSink, hits[0].Sink)
		}
	}
}

// 方括号写法也要认。
func TestBracketNotationIsDetected(t *testing.T) {
	js := `el.innerHTML = settings["zzqNeverSet"];`
	hits := MineGadgetReads(js)
	if !hasKey(hits, "zzqNeverSet") {
		t.Errorf("方括号写法没认出来, 实际 %v", keysOf(hits))
	}
}

// 同一处不能报两遍。
func TestDuplicateReadsAreFolded(t *testing.T) {
	js := strings.Repeat(`new Function(opts.zzqSame, "_", s);`+"\n", 20)
	if n := len(MineGadgetReads(js)); n != 1 {
		t.Errorf("同一个读取报了 %d 次, 应该只报 1 次", n)
	}
}

// 单个脚本要有上限。命中本来就该稀少, 一个脚本吐出几十条说明判据坏了,
// 这时候截断比放任更好 —— 噪声会把真的那条埋掉。
func TestPerScriptCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString("new Function(opts.zzq" + string(rune('a'+i%26)) + string(rune('0'+i/26)) + ", \"_\", s);\n")
	}
	if n := len(MineGadgetReads(b.String())); n > maxGadgetReadsPerScript {
		t.Errorf("报了 %d 条, 超过上限 %d", n, maxGadgetReadsPerScript)
	}
}

// 空输入不能崩。
func TestEmptyInput(t *testing.T) {
	if hits := MineGadgetReads(""); len(hits) != 0 {
		t.Errorf("空输入应返回空, 实际 %d 条", len(hits))
	}
}

// 真实打包产物上的信噪比。
//
// 实测 post.ch 的 main.js (1.17 MB) 只出两条, 都是真的 gadget 候选:
// settings.variable (已证实可利用) 和 options.customError。
// 这条守卫盯的是"别退化成噪声机器"—— 一兆的代码吐出几十条就等于没用。
func TestSignalToNoiseOnBundleSizedInput(t *testing.T) {
	// 造一段有正常代码密度、但没有 gadget 的"打包产物"
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		b.WriteString(`function f` + string(rune('a'+i%26)) + `(a,b){var o={name:a,value:b};` +
			`el.innerHTML=o.name;$(x).html(o.value);return o;}` + "\n")
	}
	hits := MineGadgetReads(b.String())
	if len(hits) != 0 {
		t.Errorf("正常代码不该产出命中, 实际 %d 条: %v", len(hits), keysOf(hits))
	}
}

// gadgetReadsEager 是重构前的写法, 原样保留当参照物。
//
// 无条件先算 assignedKeys, 每条规则都跑。新写法把 assignedKeys 推迟到
// 真有候选命中之后, 并给每条规则加了一道"必需字面量"的前置检查 ——
// 两处都只可能少跑, 不可能少报。这个函数就是用来证明这句话的。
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
		t.Errorf("%s: 旧写法 %d 条, 新写法 %d 条\n  旧 %v\n  新 %v",
			why, len(want), len(got), keysOf(want), keysOf(got))
		return
	}
	for i := range want {
		if want[i] != got[i] {
			t.Errorf("%s: 第 %d 条不一样\n  旧 %+v\n  新 %+v", why, i+1, want[i], got[i])
		}
	}
}

// 构造用例上的等价性。
func TestGadgetRefactorMatchesEagerOnCases(t *testing.T) {
	for _, c := range []struct{ js, why string }{
		{"", "空输入"},
		{"var a = 1;", "什么都没有"},
		{underscoreTemplateSnippet, "underscore 那条真 gadget"},
		{`new Function(opts.zzqA, "_", s)`, "new Function"},
		{`eval(opts.zzqB)`, "eval"},
		{`el.innerHTML = opts.zzqC`, "innerHTML"},
		{`$(el).html(opts.zzqD)`, "jQuery.html"},
		{`document.write(opts.zzqE)`, "document.write"},
		{`el.insertAdjacentHTML("beforeend", opts.zzqF)`, "insertAdjacentHTML"},
		{`setTimeout(arguments.callee, 10)`, "宿主对象"},
		{`var d={variable:1}; new Function(d.variable)`, "赋过值的键"},
		{`el.innerHTML = "<b>x</b>"`, "字面量"},
		{`el.innerHTML = resp.data`, "常见属性名"},
		{`el.innerHTML = settings["zzqNeverSet"]`, "方括号"},
		{`Function; eval; innerHTML; .html; document.write; insertAdjacentHTML`, "只有字面量没有调用"},
		{strings.Repeat(`new Function(opts.zzqSame, "_", s);`+"\n", 20), "重复命中"},
	} {
		sameGadgets(t, c.js, c.why)
	}
}

// 随机输入上的等价性。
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
		sameGadgets(t, b.String(), "随机输入")
	}
}

// 真实脚本上的等价性。
func TestGadgetRefactorMatchesEagerOnRealScripts(t *testing.T) {
	dir := os.Getenv("RSCAN_FX")
	if dir == "" {
		t.Skip("没给 RSCAN_FX")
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
	t.Logf("在 %d 个真实文件上答案一致, 共 %d 条命中", n, hits)
}

// 每条规则的必需字面量必须真的是必需的。
//
// Need 写错一个字, 那条规则就会被前置检查静默关掉 ——
// 表现是"这个站没有 gadget", 不是"出错了"。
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
			t.Errorf("规则 %s 没有对应的样本, 这条用例要补", s.Name)
			continue
		}
		if !s.Re.MatchString(sample) {
			t.Errorf("样本 %q 本来就不命中 %s, 用例写错了", sample, s.Name)
			continue
		}
		if !strings.Contains(sample, s.Need) {
			t.Errorf("%s 的必需字面量 %q 在能命中的样本里都没有, 这条规则会被静默关掉",
				s.Name, s.Need)
		}
	}
}
