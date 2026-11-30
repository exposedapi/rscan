package detect

import (
	"strings"
	"testing"

	"github.com/r1s1226/rscan/internal/model"
)

const mark = "ZXQ7K2M9"

// BS is the backslash, written by concatenation to avoid escaping ambiguity at the source level.
var BS = "\x5c"

func ctxOf(t *testing.T, body string) model.Context {
	t.Helper()
	offs := FindAll(body, mark)
	if len(offs) != 1 {
		t.Fatalf("want exactly 1 reflection site, got %d; body=%q", len(offs), body)
	}
	refs := Analyze(body, offs)
	if len(refs) != 1 {
		t.Fatalf("Analyze returned %d, want 1; body=%q", len(refs), body)
	}
	return refs[0].Context
}

func TestContextClassification(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{"HTML text node", "<div>" + mark + "</div>", model.CtxHTMLText},
		{"double-quoted attribute", "<a title=" + q(mark) + ">x</a>", model.CtxAttrDouble},
		{"single-quoted attribute", "<a title='" + mark + "'>x</a>", model.CtxAttrSingle},
		{"unquoted attribute", "<a title=" + mark + ">x</a>", model.CtxAttrUnquoted},
		{"URL attribute href", "<a href=" + q(mark) + ">x</a>", model.CtxURLAttr},
		{"URL attribute iframe src", "<iframe src=" + q(mark) + "></iframe>", model.CtxURLAttr},
		// script[src] is not on the list: the javascript: pseudo-protocol does not execute there
		{"script src demoted", "<script src=" + q(mark) + "></script>", model.CtxAttrDouble},
		{"event handler", "<a onclick=" + q(mark) + ">x</a>", model.CtxEventHandler},
		{"at an attribute name", "<a " + mark + "=1>x</a>", model.CtxAttrName},
		{"at a tag name", "<" + mark + ">", model.CtxTagName},
		{"HTML comment", "<!-- " + mark + " -->", model.CtxHTMLComment},
		{"textarea RCDATA", "<textarea>" + mark + "</textarea>", model.CtxRCDATA},
		{"title RCDATA", "<title>" + mark + "</title>", model.CtxRCDATA},
		{"style block", "<style>a{color:" + mark + "}</style>", model.CtxStyleBlock},
		{"JS double-quoted string", "<script>var a=" + q(mark) + ";</script>", model.CtxScriptString},
		{"JS single-quoted string", "<script>var a='" + mark + "';</script>", model.CtxScriptString},
		{"JS template string", "<script>var a=`" + mark + "`;</script>", model.CtxScriptTmpl},
		{"JS bare code block", "<script>foo(" + mark + ");</script>", model.CtxScriptBlock},
		{"JS line comment", "<script>// " + mark + "\nvar a=1;</script>", model.CtxScriptComment},
		{"JS block comment", "<script>/* " + mark + " */var a=1;</script>", model.CtxScriptComment},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("context verdict wrong\n  body = %s\n  want = %s\n  got  = %s", c.body, c.want, got)
			}
		})
	}
}

func q(s string) string { return "\"" + s + "\"" }

// TestEndTagDoesNotReenterRawText covers a pitfall that really does get stepped on:
// after </script> it must go back to ordinary HTML text, and not be taken for entering the
// script area again.
func TestEndTagDoesNotReenterRawText(t *testing.T) {
	body := "<script>var a=1;</script><div>" + mark + "</div>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("after closing the script it should go back to HTML text, got %s", got)
	}
}

// TestDoctypeNotTreatedAsComment covers the problem that <!DOCTYPE> and <!-- --> have different
// end conditions.
func TestDoctypeNotTreatedAsComment(t *testing.T) {
	body := "<!DOCTYPE html><html><body><p>" + mark + "</p></body></html>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("after DOCTYPE it should go back to HTML text, got %s", got)
	}
}

// TestScriptCloseInsideJSString is a very key point in XSS:
// even when the reflection point is inside a JS string, </script> still terminates the script
// block.
// A backend that only does JS string escaping without filtering </script gets broken through
// here.
func TestScriptCloseInsideJSString(t *testing.T) {
	body := "<script>var a=\"</script><div>" + mark + "</div>\";</script>"
	if got := ctxOf(t, body); got != model.CtxHTMLText {
		t.Errorf("a </script> inside a string should terminate the script block, got %s", got)
	}
}

// TestEscapedQuoteInJSString verifies that a backslash escape does not make the state machine
// leave the string early.
func TestEscapedQuoteInJSString(t *testing.T) {
	body := "<script>var a=\"x" + BS + "\"" + mark + "\";</script>"
	if got := ctxOf(t, body); got != model.CtxScriptString {
		t.Errorf("an escaped quote should not end the string, got %s", got)
	}
}

// TestMultipleReflections verifies that a single pass correctly gives the context of each of
// several reflection sites.
func TestMultipleReflections(t *testing.T) {
	body := "<div>" + mark + "</div><a href=" + q(mark) + ">x</a><script>var v='" + mark + "';</script>"
	offs := FindAll(body, mark)
	if len(offs) != 3 {
		t.Fatalf("want 3 reflection sites, got %d", len(offs))
	}
	refs := Analyze(body, offs)
	if len(refs) != 3 {
		t.Fatalf("Analyze returned %d, want 3", len(refs))
	}
	want := []model.Context{model.CtxHTMLText, model.CtxURLAttr, model.CtxScriptString}
	for i, w := range want {
		if refs[i].Context != w {
			t.Errorf("reflection site %d: want %s, got %s (snippet=%q)", i, w, refs[i].Context, refs[i].Snippet)
		}
	}
}

// TestSnippetCaptured verifies that the evidence snippet for the report really does contain the
// reflection site itself.
func TestSnippetCaptured(t *testing.T) {
	body := strings.Repeat("A", 200) + "<div>" + mark + "</div>" + strings.Repeat("B", 200)
	refs := Analyze(body, FindAll(body, mark))
	if len(refs) != 1 || !strings.Contains(refs[0].Snippet, mark) {
		t.Fatalf("the evidence snippet does not contain the reflection site: %+v", refs)
	}
}

// TestURLAttrRequiresValueStart covers a real false positive.
//
// The javascript: pseudo-protocol only takes effect when it occupies the whole URL. When it
// lands in the middle of a path,
// href="/assets/doc/merkblatt_javascript:alert(1).pdf" is just a broken relative path and
// will not execute anything. Without this test the scanner reports a whole crop of
// URL-attribute vulnerabilities that do not go through -- and this "parameter inside the file
// name" form is extremely common on real sites.
func TestURLAttrRequiresValueStart(t *testing.T) {
	cases := []struct {
		name string
		body string
		want model.Context
	}{
		{"double-quoted href at the value start", `<a href="` + mark + `">x</a>`, model.CtxURLAttr},
		{"single-quoted href at the value start", `<a href='` + mark + `'>x</a>`, model.CtxURLAttr},
		{"unquoted href at the value start", `<a href=` + mark + `>x</a>`, model.CtxURLAttr},
		{"iframe src at the value start", `<iframe src="` + mark + `">`, model.CtxURLAttr},
		{"form action at the value start", `<form action="` + mark + `">`, model.CtxURLAttr},

		// Anything with the wrong element is demoted. These entries were bought with a false
		// positive:
		// originally only the attribute name was looked at, so <img src> too was reported as
		// "the javascript: pseudo-protocol can be used".
		// In practice the thumb parameter of api-se2.editor.example.com lands exactly inside
		// <img src>,
		// where javascript: does not execute in any modern browser.
		// The url parameter on the same endpoint lands inside <a href>, and that one is real.
		{"img src demoted", `<img src="` + mark + `">`, model.CtxAttrDouble},
		{"video poster demoted", `<video poster="` + mark + `">`, model.CtxAttrDouble},
		{"object data demoted", `<object data="` + mark + `">`, model.CtxAttrDouble},
		{"link href demoted", `<link href="` + mark + `">`, model.CtxAttrDouble},
		{"a ping demoted", `<a ping="` + mark + `">x</a>`, model.CtxAttrDouble},

		{"href in the middle of the path", `<a href="/doc/merkblatt_` + mark + `.pdf">x</a>`, model.CtxAttrDouble},
		{"href inside the query string", `<a href="/search?q=` + mark + `">x</a>`, model.CtxAttrDouble},
		{"single-quoted href in the middle of the path", `<a href='/a/` + mark + `/b'>x</a>`, model.CtxAttrSingle},
		{"unquoted src in the middle of the path", `<img src=/a/` + mark + `.png>`, model.CtxAttrUnquoted},
		{"iframe src in the middle of the path", `<iframe src="/a/` + mark + `">`, model.CtxAttrDouble},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ctxOf(t, c.body); got != c.want {
				t.Errorf("context verdict wrong\n  body = %s\n  want = %s\n  got  = %s", c.body, c.want, got)
			}
		})
	}
}

// TestNonURLAttrUnaffected verifies that ordinary attributes are not affected by this rule.
func TestNonURLAttrUnaffected(t *testing.T) {
	if got := ctxOf(t, `<a title="prefix `+mark+`">x</a>`); got != model.CtxAttrDouble {
		t.Errorf("a reflection site in the middle of an ordinary attribute should be a double-quoted attribute, got %s", got)
	}
	if got := ctxOf(t, `<a onclick="f('`+mark+`')">x</a>`); got != model.CtxEventHandler {
		t.Errorf("an event handler is an executable context wherever it lands, got %s", got)
	}
}

// A verbatim fragment from a real site: one and the same endpoint, two parameters, two verdicts.
//
// api-se2.editor.example.com/1/Template.nhn puts the url parameter into <a href>,
// and the thumb parameter into <img src>. Originally only the attribute name was looked at, and
// both were reported as High with "the javascript: pseudo-protocol can be used" -- and the img
// one does not go through.
//
// This endpoint has one more feature that makes it especially good at exposing the problem: it
// entity-encodes < > " ' & completely,
// so the pseudo-protocol is the only way out. Get it wrong and it is a purely false High, with
// no other path to fall back on.
func TestNaverEditorTemplateRealSnippet(t *testing.T) {
	const snippet = `<div style="float:left; width:120px;">` +
		`<a href="%s" target="_blank">` +
		`<img src="%s" alt="f" width="120" height="150" border="0"></a></div>`

	// url lands in a[href]: real, executes on a single click
	inHref := strings.Replace(snippet, "%s", mark, 1)
	inHref = strings.Replace(inHref, "%s", "https://x/y.jpg", 1)
	if got := ctxOf(t, inHref); got != model.CtxURLAttr {
		t.Errorf("a[href] should be judged a URL attribute, got %s", got)
	}

	// thumb lands in img[src]: does not go through, must be demoted
	inImg := strings.Replace(snippet, "%s", "https://people.search.example.com/", 1)
	inImg = strings.Replace(inImg, "%s", mark, 1)
	if got := ctxOf(t, inImg); got == model.CtxURLAttr {
		t.Errorf("img[src] should not be judged a URL attribute -- javascript: does not execute there")
	}
}

// Not one of the combinations on the list may go missing, lest a slip of the hand while editing
// deletes the few that really do go through.
func TestURLAttrExecWhitelistCoversKnownExecutors(t *testing.T) {
	for _, want := range []string{
		"a|href", "area|href", "form|action",
		"button|formaction", "input|formaction", "iframe|src",
	} {
		if !urlAttrExec[want] {
			t.Errorf("%s can execute a pseudo-protocol, yet is not on the list", want)
		}
	}
	// Not one of those confirmed by testing not to execute may slip in
	for _, bad := range []string{
		"img|src", "script|src", "link|href", "object|data",
		"embed|src", "video|poster", "body|background", "a|ping",
	} {
		if urlAttrExec[bad] {
			t.Errorf("the javascript: in %s does not execute, it should not be on the list", bad)
		}
	}
}
