package detect

import (
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

// A quote inside a regex literal is not a string delimiter.
//
// This one guards a real false positive. On 2026-09-23, scanning the QR-code login page of
// open.weixin.example.com, the state parameter was reported as "High / Reflected /
// script_comment", and the payload */alert(1);/* was even given for it.
// The actual reflection site is the JS string "...&state=<reflection point>", and moreover
// " ' < > \ are all escaped -- the string cannot be closed at all, and that payload would only
// become a piece of ordinary text inside the string.
//
// The source of the drift is this regex in the script: /['"<>`]|script:/gi . All three kinds of
// quote are in it, the lexer did not recognise regex literals, so it took them for string
// delimiters, after which the quote parity of the whole script was inverted; minified code has
// no newlines, so the // inside the later "https://..." carried the state into a line comment,
// which continued all the way to the reflection point.
//
// The cost of a false positive is more immediate than that of a missed finding: a user takes
// this one and files a bounty report with it, and their reputation suffers.
func TestRegexLiteralDoesNotBreakStringTracking(t *testing.T) {
	// Reproduce the shape of the real script: a regex containing all three kinds of quote, then
	// a URL string containing //, and finally the reflection point landing in an ordinary
	// double-quoted string.
	body := `<script>` +
		`var l="x";l=l.replace(/['"<>` + "`" + `]|script:/gi,"");` +
		`(new Image).src="https://support.example.com/c";` +
		`t+="&state=` + mark + `";</script>`

	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("the reflection site is inside a JS string, yet was classified as %s", got)
	}
}

// A slash inside a regex does not end the regex, whether it is escaped or in a character class.
func TestRegexSlashHandling(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{
			"an escaped slash does not end the regex",
			`<script>s=s.replace(/data:text` + BS + `/html/gi,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"a slash in a character class does not end the regex",
			`<script>s=s.replace(/[/"']/g,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"an escaped closing bracket does not end the character class",
			`<script>s=s.replace(/[` + BS + `]"]/g,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"flags after the regex do not affect later parsing",
			`<script>s=s.replace(/a/gi,"");t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("classified as %s, want %s", got, c.want)
			}
		})
	}
}

// A division sign must not be taken for the start of a regex.
//
// Getting it wrong in that direction is just as harmful: taking a division sign for a regex
// swallows everything up to the next slash, and the real code and strings in between are all
// lost. The only basis for the decision is the previous meaningful token.
func TestDivisionIsNotMistakenForRegex(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{
			"a slash after an identifier is a division sign",
			`<script>var r=a/b;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"a slash after a closing parenthesis is a division sign",
			`<script>var r=(a+b)/2;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"a slash after a digit is a division sign",
			`<script>var r=100/4;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
		{
			"a slash after a closing bracket is a division sign",
			`<script>var r=x[0]/2;var t="` + mark + `";</script>`,
			model.CtxScriptString,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("classified as %s, want %s", got, c.want)
			}
		})
	}
}

// A slash after a keyword is a regex, not a division sign.
func TestKeywordBeforeRegex(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"return", `<script>function f(){return /['"]/.test(x)};t="` + mark + `";</script>`},
		{"typeof", `<script>if(typeof /['"]/==="object"){};t="` + mark + `";</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptString {
				t.Errorf("classified as %s, want %s", got, model.CtxScriptString)
			}
		})
	}
}

// Landing inside a regex literal has to be a category of its own, neither a string nor bare code.
//
// Lumping it into bare code creates a new false positive: the bare-code category has a template
// that judges things viable as soon as ( ) ; are there, with the payload
// ;alert(1); -- yet those characters landing inside a regex are only regex source and not one
// line of them will execute.
// Lumping it into a string is wrong just the same, because it would suggest closing with a
// quote, while the delimiter of a regex is the slash.
// Only with a regex in a category of its own are the requirements written accurately: there has
// to be a slash to close the regex out before appending a statement is even on the table.
func TestReflectionInsideRegexLiteral(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"regex body", `<script>var re=/^` + mark + `$/;</script>`},
		{"inside a regex character class", `<script>var re=/[` + mark + `]/g;</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptRegex {
				t.Errorf("the reflection site is inside a regex literal, classified as %s", got)
			}
		})
	}
}

// Real comments still have to be recognised -- do not cut that ability away in the course of
// fixing a false positive.
func TestRealCommentsStillDetected(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"block comment", `<script>var a=1;/* ` + mark + ` */var b=2;</script>`},
		{"line comment", "<script>var a=1;// " + mark + "\nvar b=2;</script>"},
		{"block comment after a regex", `<script>s.replace(/['"]/g,"");/* ` + mark + ` */</script>`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != model.CtxScriptComment {
				t.Errorf("classified as %s, want %s", got, model.CtxScriptComment)
			}
		})
	}
}

// An unterminated regex meeting a newline has to recover on the spot, and must not drag the
// whole rest of the script in with it.
//
// Getting the judgement wrong is unavoidable; what matters is that the mistake cannot spread
// without limit. A regex cannot span lines, so a newline is a natural gate.
func TestUnterminatedRegexRecoversAtNewline(t *testing.T) {
	body := "<script>var a=(/unterminated\nvar t=\"" + mark + "\";</script>"
	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("it should recover after the newline, got %s", got)
	}
}
