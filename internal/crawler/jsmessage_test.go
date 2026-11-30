package crawler

import (
	"strings"
	"testing"
)

// A handler that does not check the origin and can land in a dangerous sink must be singled out.
//
// This is the shape of the practice target's /dom/message: whatever it receives it stuffs into innerHTML.
func TestRiskyHandlerIsFound(t *testing.T) {
	js := `window.addEventListener('message', function(e){` +
		`var d = (e.data && e.data.message) ? e.data.message : e.data;` +
		`document.getElementById('out').innerHTML = d;});`

	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	h := hs[0]
	if h.ChecksOrigin {
		t.Error("this handler does not check the origin, it should not be judged as checking")
	}
	if !h.Risky() {
		t.Error("it does not check the origin and has a dangerous sink, it should count as a clue")
	}
	if len(h.Sinks) == 0 || !strings.Contains(strings.Join(h.Sinks, ","), "innerHTML") {
		t.Errorf("should identify the innerHTML sink, got %v", h.Sinks)
	}
	if strings.Join(h.Fields, ",") != "data,message" && len(h.Fields) == 0 {
		t.Errorf("should read out e.data's field names, got %v", h.Fields)
	}
}

// One that checks the origin should not be treated as a clue -- another site cannot post into it at all.
//
// This is the shape of bns.example.com's milo.js: the sink is a genuine eval,
// but in front of it there is a *.example.com allow-list, and measured for real a cross-origin post is blocked outright.
// Reporting it as a clue is just manufacturing noise.
func TestOriginCheckedHandlerIsNotFlagged(t *testing.T) {
	js := `window.addEventListener("message", function (e) {` +
		`if (!self.isLegalOrigin(e.origin)) { return; }` +
		`var eData = {};` +
		`if ("string" == typeof e.data) { try { eval("eData=" + e.data); } catch (err) {} }` +
		`if (eData && eData.callbackName && "done" == eData.action) {} });`

	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	h := hs[0]
	if !h.ChecksOrigin {
		t.Error("the handler referenced e.origin, it should be judged as checking the origin")
	}
	if h.Risky() {
		t.Error("a handler that checks the origin should not be treated as a clue")
	}
	// the sink is still recorded truthfully, it is just not singled out
	if len(h.Sinks) == 0 {
		t.Error("there is an eval in the body, this sink should be recorded")
	}
}

// Every form of installing a listener has to be recognised.
func TestHandlerEntryForms(t *testing.T) {
	bodies := map[string]string{
		"addEventListener double quotes": `window.addEventListener("message", function(e){eval(e.data)});`,
		"addEventListener single quotes": `addEventListener('message',function(e){eval(e.data)});`,
		"addEventListener with spaces":   `window.addEventListener ( "message" , h);eval(x.data);`,
		"onmessage assignment":           `window.onmessage = function(e){ eval(e.data) };`,
		"mixed case":                     `window.addEventListener("MESSAGE", function(e){eval(e.data)});`,
	}
	for name, js := range bodies {
		t.Run(name, func(t *testing.T) {
			if len(MineMessageHandlers(js)) == 0 {
				t.Errorf("this form was not recognised: %s", js)
			}
		})
	}
}

// A handler with no dangerous sink does not count as a clue -- getting through it is no use either.
func TestHandlerWithoutSinkIsNotRisky(t *testing.T) {
	js := `window.addEventListener('message', function(e){ console.log(e.data); count++; });`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	if hs[0].Risky() {
		t.Error("a handler that only logs should not be treated as a clue")
	}
}

// A script with no message handler should not produce a result out of nothing.
func TestNoHandlersInOrdinaryScript(t *testing.T) {
	js := `function f(a,b){return a+b} var x = document.querySelector('.msg'); x.innerHTML = 'hi';`
	if hs := MineMessageHandlers(js); len(hs) != 0 {
		t.Errorf("no handler should be mined out of an ordinary script, got %d", len(hs))
	}
}

// The message fields the handler depends on have to be read out.
//
// This is the precondition for later being able to construct a "message that will be caught": real handlers often
// require data.action to equal some value, and a generic probe posting a string over cannot get into that branch at all.
func TestHandlerFieldsAreExtracted(t *testing.T) {
	js := `window.addEventListener('message', function(e){` +
		`if (e.data.action !== 'save') return;` +
		`var t = e.data["title"]; document.write(t);});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	got := strings.Join(hs[0].Fields, ",")
	for _, want := range []string{"action", "title"} {
		if !strings.Contains(got, want) {
			t.Errorf("should read out field %q, got %v", want, hs[0].Fields)
		}
	}
}

// When one script has several handlers they have to be treated separately.
func TestMultipleHandlersJudgedSeparately(t *testing.T) {
	js := `window.addEventListener('message', function(e){if(e.origin!==o)return;eval(e.data)});` +
		strings.Repeat(" ", 2100) +
		`window.addEventListener('message', function(e){document.write(e.data)});`
	hs := MineMessageHandlers(js)
	if len(hs) != 2 {
		t.Fatalf("should mine 2 handlers, got %d", len(hs))
	}
	if !hs[0].ChecksOrigin {
		t.Error("the first one checks the origin")
	}
	if hs[1].ChecksOrigin {
		t.Error("the second one does not check the origin")
	}
	if hs[0].Risky() || !hs[1].Risky() {
		t.Errorf("only the second one should count as a clue, got %v / %v", hs[0].Risky(), hs[1].Risky())
	}
}

// "what the field must equal" has to be read out, otherwise no message that will be caught can be constructed.
//
// Real handlers commonly do one structure check before getting to work. A generic probe posting a string over
// cannot even get into that branch, and the data flow can never be measured -- this is exactly why entry points
// like postMessage have long been a blind spot in scanners.
func TestHandlerGuardsAreExtracted(t *testing.T) {
	cases := []struct {
		name  string
		js    string
		field string
		want  string
	}{
		{
			"forward comparison",
			`window.addEventListener('message',function(e){` +
				`if(e.data.action !== "save") return;` +
				`document.write(e.data.title)});`,
			"action", "save",
		},
		{
			"reverse comparison (Yoda form)",
			`window.addEventListener('message',function(e){` +
				`if("done" == e.data.action){eval(e.data.payload)}});`,
			"action", "done",
		},
		{
			"single-quoted literal",
			`window.addEventListener('message',function(e){` +
				`if(e.data.type === 'render'){document.write(e.data.html)}});`,
			"type", "render",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs := MineMessageHandlers(c.js)
			if len(hs) != 1 {
				t.Fatalf("should mine 1 handler, got %d", len(hs))
			}
			if got := hs[0].Guards[c.field]; got != c.want {
				t.Errorf("the guard value of field %s should be %q, got %q (all: %v)",
					c.field, c.want, got, hs[0].Guards)
			}
		})
	}
}

// Comparisons in the body of the handler that have nothing to do with the message should not be taken in.
//
// The consequence of taking in too many is that the constructed message carries a pile of irrelevant keys, which may
// in fact send the handler down a different branch. Only those names already confirmed to be message fields are recognised.
func TestUnrelatedComparisonsAreIgnored(t *testing.T) {
	js := `window.addEventListener('message',function(e){` +
		`var mode = getMode(); if(mode === "debug"){log()}` +
		`if(e.data.action === "go"){document.write(e.data.body)}});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	if _, bad := hs[0].Guards["mode"]; bad {
		t.Errorf("mode is a local variable, not a message field, it should not be taken into the guard values: %v", hs[0].Guards)
	}
	if hs[0].Guards["action"] != "go" {
		t.Errorf("action's guard value should be go, got %v", hs[0].Guards)
	}
}

// A handler with no guard should not have guard values made up out of nothing.
func TestNoGuardsWhenHandlerAcceptsAnything(t *testing.T) {
	js := `window.addEventListener('message',function(e){document.write(e.data)});`
	hs := MineMessageHandlers(js)
	if len(hs) != 1 {
		t.Fatalf("should mine 1 handler, got %d", len(hs))
	}
	if len(hs[0].Guards) != 0 {
		t.Errorf("this handler accepts anything, it should not have guard values: %v", hs[0].Guards)
	}
}
