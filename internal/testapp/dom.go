package testapp

import "net/http"

// DOMCase describes one known DOM vulnerability in the practice target.
type DOMCase struct {
	Path   string
	Source string // where the data comes from
	Sink   string // the dangerous receiving point
}

// DOMCases returns every known DOM vulnerability.
//
// Each one corresponds to a way of writing code that really exists. The scanner has to find all
// of them -- that is the only way to say anything definite about "whether DOM coverage is complete".
func DOMCases() []DOMCase {
	return []DOMCase{
		{"/dom", "location.hash", "innerHTML"},
		{"/dom/write", "location.hash", "document.write"},
		{"/dom/eval", "location.hash", "eval"},
		{"/dom/function", "location.hash", "Function"},
		{"/dom/timeout", "location.hash", "setTimeout"},
		{"/dom/insert", "location.hash", "insertAdjacentHTML"},
		{"/dom/outer", "location.hash", "outerHTML"},
		{"/dom/setattr", "location.hash", "setAttribute:onerror"},
		{"/dom/srcdoc", "location.hash", "iframe.srcdoc"},
		{"/dom/domparser", "location.hash", "DOMParser.parseFromString"},
		{"/dom/range", "location.hash", "createContextualFragment"},
		{"/dom/anchor", "location.hash", "a.href"},
		{"/dom/search", "location.search:q", "innerHTML"},
		{"/dom/name", "window.name", "innerHTML"},
		{"/dom/referrer", "document.referrer", "innerHTML"},
		{"/dom/message", "postMessage", "innerHTML"},
		{"/dom/message-guarded", "postMessage", "innerHTML"},
		{"/dom/storage", "localStorage", "innerHTML"},
	}
}

// ProtoPollutionCase is the practice-target case for client-side prototype-chain pollution.
//
// The shape follows how it is really written: the fragment is parsed as a query string and
// written level by level into an object through a dotted / bracketed path. This deep-merge kind
// of parser is everywhere in front-end routing, config merging and state restoration, and almost
// all of them forget to block __proto__.
const ProtoPollutionCase = "/dom/protopollute"

// SafeProtoCase is the control page: it parses the fragment the same way, but blocks the dangerous key names.
//
// Only with it is it clear that the detection judges "whether the prototype can be written to"
// and not "whether the page parses the fragment".
const SafeProtoCase = "/safe/proto-guarded"

// LibVersionCase is the case for "the page declares a library version with a known gadget".
//
// jQuery is not really loaded -- the practice target should not depend on an external file, and
// all the gadget verdict needs is the version number itself. Here jQuery.fn.jquery is faked so
// the runtime probe can read it, which also happens to verify the design decision that "the
// version is taken at runtime, the script file name is not consulted".
const LibVersionCase = "/dom/libversion"

// SafeMessageCase is the false-positive bait page for postMessage.
//
// It is one line apart from /dom/message: it checks e.origin before using the data.
// That one line is what makes it not a vulnerability -- a message sent by an off-site page is kept outside the door.
//
// This case is kept because we were caught out once: the probe used to send with
// window.postMessage to the page itself, so e.origin was the page's own origin, which any
// allow-list lets through, and so every page that "listens for message and then does something
// dangerous" was reported as a vulnerability. In a real run on bns.example.com one page produced
// 4 High findings, while the origin allow-list in that code (milo.js) was written correctly and
// a real attacker could not get through at all.
const SafeMessageCase = "/safe/message-origin"

// TemplateCase is the practice-target case for client-side template injection.
//
// It is not put into DOMCases: template injection goes down a different verdict path --
// it looks at whether the expression was evaluated, not at whether a taint flowed into some sink.
const TemplateCase = "/dom/template"

// EchoCase is the false-positive bait page for template injection: it only reflects the fragment as plain text, so it is not a vulnerability.
const EchoCase = "/dom/echohash"

// domPage builds a DOM test page.
func domPage(title, script string) string {
	return page(title, `<div id="out">loading</div><script>`+script+`</script>`)
}

// registerEchoBait hooks up the false-positive bait page for template injection.
//
// This page carries Vue's data-v-app marker, so framework detection will believe it uses a
// front-end template framework, but it has no template compiler -- the fragment is only stuffed
// into textContent as plain text.
// Vue 3's production build looks exactly like this: the runtime version carries no template
// compiler, and {{...}} is not evaluated.
//
// It is there specifically to stop a self-proving kind of misjudgement: the criterion for
// template injection is "the marker string can be found in the page", and once that literal is
// hard-coded into the payload, any page that reflects the input back will match.
// vibe.example.com is exactly how one got falsely reported as "execution confirmed", while a
// dialog payload would not pop at all.
func registerEchoBait(mux *http.ServeMux) {
	mux.HandleFunc(EchoCase, func(w http.ResponseWriter, r *http.Request) {
		writeHTML(w, page("plain text reflection", `<div data-v-app><div id="out">loading</div></div>`+
			`<script>document.getElementById('out').textContent = `+
			`decodeURIComponent(location.hash.slice(1));</script>`))
	})
}

// registerDOM hooks up every DOM test page.
func registerDOM(mux *http.ServeMux) {
	registerEchoBait(mux)

	// read the whole fragment
	hash := `var h = decodeURIComponent(location.hash.slice(1));`
	// parse the query string out of the fragment
	qs := `function gv(n){var m=new RegExp("[?&]"+n+"=([^&]*)").exec(location.hash+location.search);` +
		`return m?decodeURIComponent(m[1]):"";}`

	pages := map[string]string{
		"/dom":           hash + `document.getElementById('out').innerHTML = h;`,
		"/dom/write":     hash + `document.write("<div>"+h+"</div>");`,
		"/dom/eval":      hash + `try{eval("var t='"+h+"'");}catch(e){}`,
		"/dom/function":  hash + `try{Function("var t='"+h+"'")();}catch(e){}`,
		"/dom/timeout":   hash + `setTimeout("var t='"+h+"'", 10);`,
		"/dom/insert":    hash + `document.getElementById('out').insertAdjacentHTML('beforeend', h);`,
		"/dom/outer":     hash + `document.getElementById('out').outerHTML = "<div id=out>"+h+"</div>";`,
		"/dom/setattr":   hash + `var i=document.createElement('img');i.setAttribute('src','x');` + `i.setAttribute('onerror', h);document.getElementById('out').appendChild(i);`,
		"/dom/srcdoc":    hash + `var f=document.createElement('iframe');f.srcdoc=h;document.getElementById('out').appendChild(f);`,
		"/dom/domparser": hash + `try{var d=new DOMParser().parseFromString("<div>"+h+"</div>","text/html");` + `document.getElementById('out').appendChild(d.body.firstChild);}catch(e){}`,
		"/dom/range":     hash + `try{var r=document.createRange();r.selectNode(document.body);` + `document.getElementById('out').appendChild(r.createContextualFragment(h));}catch(e){}`,
		"/dom/anchor":    hash + `var a=document.createElement('a');a.href=h;a.textContent='go';` + `document.getElementById('out').appendChild(a);`,
		"/dom/search":    qs + `document.getElementById('out').innerHTML = gv("q");`,
		"/dom/name":      `document.getElementById('out').innerHTML = window.name;`,
		"/dom/referrer":  `document.getElementById('out').innerHTML = document.referrer;`,
		"/dom/message":   `window.addEventListener('message', function(e){` + `var d = (e.data && e.data.message) ? e.data.message : e.data;` + `document.getElementById('out').innerHTML = d;});`,
		"/dom/storage":   `document.getElementById('out').innerHTML = localStorage.getItem('redirect') || '';`,
		// treat the fragment as a query string and write it level by level into an object by path -- forgot to block __proto__
		ProtoPollutionCase: `(function(){` +
			`var q=location.hash.replace(/^#\??/,"").split("&");var o={};` +
			`for(var i=0;i<q.length;i++){var kv=q[i].split("=");if(kv.length<2)continue;` +
			`var path=kv[0].replace(/\]/g,"").split(/[\.\[]/);var cur=o;` +
			`for(var j=0;j<path.length-1;j++){if(!cur[path[j]])cur[path[j]]={};cur=cur[path[j]];}` +
			`cur[path[path.length-1]]=decodeURIComponent(kv[1]);}` +
			`document.getElementById('out').textContent='parsed';})();`,
		// the same parser, but it blocks the three dangerous key names
		SafeProtoCase: `(function(){` +
			`var bad={__proto__:1,constructor:1,prototype:1};` +
			`var q=location.hash.replace(/^#\??/,"").split("&");var o={};` +
			`for(var i=0;i<q.length;i++){var kv=q[i].split("=");if(kv.length<2)continue;` +
			`var path=kv[0].replace(/\]/g,"").split(/[\.\[]/);var cur=o;var skip=false;` +
			`for(var j=0;j<path.length;j++){if(bad[path[j]]){skip=true;break;}}` +
			`if(skip)continue;` +
			`for(var j=0;j<path.length-1;j++){if(!cur[path[j]])cur[path[j]]={};cur=cur[path[j]];}` +
			`cur[path[path.length-1]]=decodeURIComponent(kv[1]);}` +
			`document.getElementById('out').textContent='parsed';})();`,
		// check the message structure first, then do the work -- the common way real handlers are written.
		//
		// A generic probe sends over a string or an object of a fixed shape, which does not even
		// get past the if, so the data flow can never be tested. Only a message assembled from
		// the field names and the threshold value read out of the script
		// (action must equal render) gets in.
		// This page is exactly what verifies that path.
		"/dom/message-guarded": `window.addEventListener('message', function(e){` +
			`if(!e.data || e.data.action !== 'render') { return; }` +
			`document.getElementById('out').innerHTML = e.data.body;});`,
		// also postMessage -> innerHTML, but it checks the origin first.
		// It accepts only its own origin and discards anything sent by an off-site page, so this is not a vulnerability.
		// Fake a 3.2.1, which falls inside the range affected by CVE-2020-11022/11023
		LibVersionCase: `window.jQuery = { fn: { jquery: "3.2.1" } };` +
			`document.getElementById('out').textContent = 'lib page';`,
		SafeMessageCase: `window.addEventListener('message', function(e){` +
			`if (e.origin !== window.location.origin) { return; }` +
			`var d = (e.data && e.data.message) ? e.data.message : e.data;` +
			`document.getElementById('out').innerHTML = d;});`,
		// a minimal client-side template engine: it evaluates what is inside the braces as an expression and then renders it.
		// AngularJS and Vue do the same thing, only with a more complete implementation.
		"/dom/template": `window.angular={version:"1.5.8"};` + hash +
			`var tpl = "<div>" + h + "</div>";` +
			`var parts = tpl.split("{{");` +
			`var out = parts[0];` +
			`for (var i = 1; i < parts.length; i++) {` +
			`  var j = parts[i].indexOf("}}");` +
			`  if (j < 0) { out += "{{" + parts[i]; continue; }` +
			`  var expr = parts[i].slice(0, j);` +
			`  try { out += String(eval(expr)); } catch (e) { out += "{{" + expr + "}}"; }` +
			`  out += parts[i].slice(j + 2);` +
			`}` +
			`document.getElementById("out").innerHTML = out;`,
	}

	for path, script := range pages {
		p, sc := path, script
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			writeHTML(w, domPage("DOM test "+p, sc))
		})
	}
}
