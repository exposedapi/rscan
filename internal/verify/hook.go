package verify

import (
	"encoding/json"
	"strings"
)

// taintPlaceholder is replaced at run time by the taint prefix of this scan.
const taintPlaceholder = "__RSCAN_TAINT__"

// sourcesPlaceholder is replaced by the "input source -> taint string" mapping.
const sourcesPlaceholder = "__RSCAN_SOURCES__"

// SourceTaints describes the taints to be written into each of the non-URL input sources.
//
// The taint in the URL is carried straight in by the address being visited, while the few
// sources below must be set up before the page's scripts start running, otherwise the page reads
// an empty value and that data flow can never be detected.
type SourceTaints struct {
	// Name is written into window.name. It is kept across pages, and is a classic controllable input.
	Name string `json:"name,omitempty"`
	// Referrer overrides the value document.referrer returns.
	Referrer string `json:"referrer,omitempty"`
	// Message is delivered by postMessage after the page has loaded.
	Message string `json:"message,omitempty"`
	// MessageShapes are the messages constructed after the page's own handlers.
	//
	// The generic probe only sends one string and one object of a fixed shape, whereas real
	// handlers commonly do a structural check first -- if (e.data.action !== "save") return; --
	// which the generic probe cannot even get past, so nothing of the data flow behind it can be
	// detected at all.
	// What goes in here are messages assembled from the field names and gate values read out of
	// the script, with the taint placed on a non-gate field and the gate fields filled in with
	// the value they require.
	MessageShapes []map[string]string `json:"messageShapes,omitempty"`
	// Storage is written into localStorage and sessionStorage.
	Storage string `json:"storage,omitempty"`
	// Cookie is written into document.cookie.
	Cookie string `json:"cookie,omitempty"`
}

// Empty reports whether there is no non-URL source to set up at all.
func (s SourceTaints) Empty() bool {
	return s.Name == "" && s.Referrer == "" && s.Message == "" &&
		s.Storage == "" && s.Cookie == "" && len(s.MessageShapes) == 0
}

// buildHook fills the taint prefix and the input-source mapping into the hook script.
// An empty prefix means only execution confirmation is done, with no data-flow tracking.
func buildHook(taint string, src SourceTaints) string {
	js := strings.ReplaceAll(hookJS, taintPlaceholder, taint)
	b, err := json.Marshal(src)
	if err != nil {
		b = []byte("{}")
	}
	return strings.ReplaceAll(js, sourcesPlaceholder, string(b))
}

// hookJS is injected before any script of the page runs.
//
// It does three things:
//
//  1. It takes over alert/confirm/prompt. When the payload executes it calls alert(token), and
//     the token is recorded here, while a real dialog that would jam the browser is avoided.
//  2. It sets up the non-URL input sources. window.name, document.referrer, postMessage,
//     storage and cookie are all controllable data the page can read, and they must be written
//     before the page's scripts start running.
//  3. It hooks every DOM sink that treats a string as HTML or as code. The taint flowing into
//     any one of them means user-controllable data has reached a dangerous position -- that is
//     the basis for a DOM XSS verdict.
//     A purely front-end vulnerability cannot be seen at all in the server-side response, it can
//     only be caught in the browser at run time.
const hookJS = `
(function () {
  if (window.__rscanReady) { return; }
  window.__rscanReady = true;
  window.__rscanHits = [];

  var TAINT = "__RSCAN_TAINT__";
  var SRC = __RSCAN_SOURCES__;

  function record(kind, value) {
    try {
      var s = String(value);
      if (s.length > 400) { s = s.slice(0, 400); }
      var item = { kind: kind, value: s };
      window.__rscanHits.push(item);
      // Record a copy in the top-level window at the same time.
      //
      // The hook is injected into every frame, but the result is read from the array of the
      // top-level window. A payload that executes inside a srcdoc or a dynamic iframe is lost if
      // it is recorded only in its own copy -- writing a copy upwards when the origin is the
      // same is what makes cross-frame execution visible.
      if (window.top !== window) {
        try {
          if (!window.top.__rscanHits) { window.top.__rscanHits = []; }
          window.top.__rscanHits.push(item);
        } catch (e) {}
      }
    } catch (e) {}
  }

  // Prototype-chain pollution: knowing "it was polluted" is not enough, we also have to know "who polluted it".
  //
  // Reporting no more than "Object.prototype was written to" is of very limited value -- the user
  // holding that line still has to go and dig through a megabyte of bundled output themselves to
  // find the pollution point. And a machine does that job far faster than a person:
  // install a setter on the mark name, record the call stack when the write happens, and the
  // source of the pollution jumps out by itself.
  //
  // The setter must really store the value (define it as an own property), otherwise the later
  // test ({})["__rscanPP__"] !== undefined is always false and the pollution cannot be detected at all.
  var PPMARK = "__rscanPP__";
  window.__rscanPPStack = "";
  try {
    Object.defineProperty(Object.prototype, PPMARK, {
      configurable: true,
      enumerable: false,
      get: function () { return undefined; },
      set: function (v) {
        try {
          if (!window.__rscanPPStack) {
            window.__rscanPPStack = String(new Error().stack || "");
          }
        } catch (e) {}
        try {
          Object.defineProperty(this, PPMARK, {
            value: v, writable: true, configurable: true, enumerable: true
          });
        } catch (e) {}
      }
    });
  } catch (e) {}

  // When internalWrite is true, the write happening now is the hook's own doing, not the page's.
  //
  // The iframe used to deliver the postMessage has to write the taint into srcdoc, and srcdoc is
  // itself a monitored sink. Without the distinction, the scanner reports its own delivery action
  // as a DOM vulnerability -- and that is exactly what happened in practice: /dom/message
  // reported "postMessage -> iframe.srcdoc", which looks like a true positive but is really the
  // scanner proving itself; worse still, it squeezed out the page's real innerHTML data flow,
  // and that is the one that should have been reported.
  var internalWrite = false;

  function sink(name, value) {
    try {
      if (!TAINT || internalWrite) { return; }
      var s = String(value);
      if (s.indexOf(TAINT) !== -1) { record("sink:" + name, s); }
    } catch (e) {}
  }

  // ---- Dialogs: the signal that the payload executed ----
  var dialogs = ["alert", "confirm", "prompt"];
  for (var i = 0; i < dialogs.length; i++) {
    (function (n) {
      try { window[n] = function (v) { record("exec:" + n, v === undefined ? "" : v); return true; }; } catch (e) {}
    })(dialogs[i]);
  }

  // ---- Setting up the non-URL input sources ----
  try { if (SRC.name) { window.name = SRC.name; } } catch (e) {}
  try {
    if (SRC.referrer) {
      Object.defineProperty(document, "referrer", {
        configurable: true,
        get: function () { return "https://rscan.invalid/?r=" + SRC.referrer; }
      });
    }
  } catch (e) {}
  try {
    if (SRC.storage) {
      var keys = ["redirect", "returnUrl", "next", "lang", "user", "data", "msg", "theme", "q"];
      for (var k = 0; k < keys.length; k++) {
        try { localStorage.setItem(keys[k], SRC.storage); } catch (e) {}
        try { sessionStorage.setItem(keys[k], SRC.storage); } catch (e) {}
      }
    }
  } catch (e) {}
  try {
    if (SRC.cookie) {
      var ck = ["lang", "theme", "ref", "msg"];
      for (var c = 0; c < ck.length; c++) {
        try { document.cookie = ck[c] + "=" + SRC.cookie + "; path=/"; } catch (e) {}
      }
    }
  } catch (e) {}

  // ---- HTML-injection sinks ----
  function wrapFn(obj, name, label, argIdx) {
    try {
      var orig = obj[name];
      if (typeof orig !== "function") { return; }
      obj[name] = function () {
        try {
          if (argIdx < 0) {
            for (var a = 0; a < arguments.length; a++) { sink(label, arguments[a]); }
          } else { sink(label, arguments[argIdx]); }
        } catch (e) {}
        return orig.apply(this, arguments);
      };
    } catch (e) {}
  }

  function hookProp(proto, prop, label) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set) { return; }
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: d.enumerable,
        get: function () { return d.get ? d.get.call(this) : undefined; },
        set: function (v) { sink(label || prop, v); return d.set.call(this, v); }
      });
    } catch (e) {}
  }

  wrapFn(document, "write", "document.write", -1);
  wrapFn(document, "writeln", "document.writeln", -1);

  hookProp(Element.prototype, "innerHTML", "innerHTML");
  hookProp(Element.prototype, "outerHTML", "outerHTML");
  try { hookProp(ShadowRoot.prototype, "innerHTML", "shadowRoot.innerHTML"); } catch (e) {}
  try { hookProp(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc"); } catch (e) {}

  wrapFn(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
  try { wrapFn(Element.prototype, "setHTML", "setHTML", 0); } catch (e) {}
  try { wrapFn(Range.prototype, "createContextualFragment", "createContextualFragment", 0); } catch (e) {}
  try { wrapFn(DOMParser.prototype, "parseFromString", "DOMParser.parseFromString", 0); } catch (e) {}

  // setAttribute is the one most easily overlooked: the attribute name itself decides whether it
  // is dangerous, and writing user data into onerror or href is every bit as fatal as writing it
  // into innerHTML.
  try {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (n, v) {
      try {
        var ln = String(n).toLowerCase();
        if (ln.indexOf("on") === 0 || ln === "href" || ln === "src" || ln === "srcdoc" ||
            ln === "action" || ln === "formaction" || ln === "data" || ln === "xlink:href") {
          sink("setAttribute:" + ln, v);
        }
      } catch (e) {}
      return origSetAttr.apply(this, arguments);
    };
  } catch (e) {}

  // ---- Assignments to attributes that are treated as a URL ----
  hookProp(HTMLAnchorElement.prototype, "href", "a.href");
  try { hookProp(HTMLScriptElement.prototype, "src", "script.src"); } catch (e) {}
  try { hookProp(HTMLIFrameElement.prototype, "src", "iframe.src"); } catch (e) {}
  try { hookProp(HTMLImageElement.prototype, "src", "img.src"); } catch (e) {}
  try { hookProp(HTMLFormElement.prototype, "action", "form.action"); } catch (e) {}
  try { hookProp(HTMLObjectElement.prototype, "data", "object.data"); } catch (e) {}

  // ---- Code-execution sinks ----
  try {
    var origEval = window.eval;
    window.eval = function (code) { sink("eval", code); return origEval.call(window, code); };
  } catch (e) {}
  try {
    var OrigFunction = window.Function;
    var PatchedFunction = function () {
      try { for (var a = 0; a < arguments.length; a++) { sink("Function", arguments[a]); } } catch (e) {}
      return OrigFunction.apply(this, arguments);
    };
    PatchedFunction.prototype = OrigFunction.prototype;
    window.Function = PatchedFunction;
  } catch (e) {}
  try {
    var origTimeout = window.setTimeout;
    window.setTimeout = function (fn) {
      if (typeof fn === "string") { sink("setTimeout", fn); }
      return origTimeout.apply(window, arguments);
    };
    var origInterval = window.setInterval;
    window.setInterval = function (fn) {
      if (typeof fn === "string") { sink("setInterval", fn); }
      return origInterval.apply(window, arguments);
    };
  } catch (e) {}

  // ---- Navigation sinks: the javascript: pseudo-protocol executes directly ----
  try {
    wrapFn(window.location, "assign", "location.assign", 0);
    wrapFn(window.location, "replace", "location.replace", 0);
    wrapFn(window, "open", "window.open", 0);
  } catch (e) {}
  try { hookProp(Location.prototype, "href", "location.href"); } catch (e) {}

  // ---- jQuery: wait until it has loaded before hooking it ----
  try {
    var jqTries = 0;
    var jqTimer = setInterval(function () {
      jqTries++;
      if (jqTries > 40) { clearInterval(jqTimer); return; }
      var jq = window.jQuery || window.$;
      if (!jq || !jq.fn || jq.__rscanHooked) { return; }
      jq.__rscanHooked = true;
      clearInterval(jqTimer);
      var names = ["html", "append", "prepend", "before", "after", "replaceWith", "wrap"];
      for (var n = 0; n < names.length; n++) { wrapFn(jq.fn, names[n], "jQuery." + names[n], 0); }
      if (jq.parseHTML) { wrapFn(jq, "parseHTML", "jQuery.parseHTML", 0); }
      if (jq.globalEval) { wrapFn(jq, "globalEval", "jQuery.globalEval", 0); }
    }, 60);
  } catch (e) {}

  // ---- The postMessage source: delivery must come from a foreign origin ----
  //
  // window.postMessage(...) sending straight to ourselves is deliberately not used here.
  // When we send to ourselves, e.origin is the page's own origin and any origin allow-list lets
  // it through, so every page that listens for message and then does something dangerous gets
  // reported as a vulnerability, however strictly it validates.
  //
  // We paid for this in practice: bns.example.com was reported as a High of postMessage -> eval,
  // and yet that piece of code (milo.js) did check the origin before the eval, its allow-list let
  // only *.example.com through, and the regex was written correctly too.
  // Checked side by side in the browser -- sent from the same origin the eval executes, switched
  // to a foreign origin it is kept out at the door.
  // A real attacker cannot get hold of example.com's origin, so that vulnerability does not go
  // through at all.
  //
  // The fix is to use an iframe that is sandboxed and carries no allow-same-origin as the sender;
  // its origin is "null", which amounts to an external site. This way:
  //   a page that does not check the origin -- takes it as before, not one real vulnerability is lost;
  //   a page that does check the origin -- keeps it out, and we then no longer report it.
  //
  // The cost has to be stated plainly: a weak check such as indexOf("example.com") can be got
  // round by example.com.evil.com, but it does keep "null" out, so we do not report it -- and this
  // class of missed finding buys the disappearance of a whole class of false positives.
  // Covering it would take a real attacker domain, and a scanner cannot make one up.
  try {
    if (SRC.message) {
      var payloads = [
        SRC.message,
        { data: SRC.message, type: "message", message: SRC.message }
      ];
      // The messages assembled after the page's own handlers are queued behind them and delivered together.
      //
      // The two above are generic shapes, and not one of them gets in against a handler that
      // checks the structure before doing anything.
      // These few are assembled from the field names and gate values read out of the script: the
      // gate fields are filled in with the value they require and the taint goes on the remaining
      // fields -- only then is there any question of walking into that branch.
      try {
        if (SRC.messageShapes && SRC.messageShapes.length) {
          for (var si = 0; si < SRC.messageShapes.length; si++) {
            payloads.push(SRC.messageShapes[si]);
          }
        }
      } catch (e) {}
      var frame = document.createElement("iframe");
      frame.setAttribute("sandbox", "allow-scripts");
      frame.setAttribute("aria-hidden", "true");
      frame.style.cssText = "display:none!important;width:0;height:0;border:0";

      // Deliver it several times. The page's listener may only be installed after
      // DOMContentLoaded, and delivering just once easily gets in ahead of it, which leaves the
      // data flow undetectable.
      // The taint string carries probe characters such as <x>, so the angle brackets have to be
      // escaped before it is assembled into srcdoc, otherwise a single </script is enough to cut
      // this delivery script short early.
      var enc = JSON.stringify(payloads).replace(/</g, "\\u003c");
      internalWrite = true;
      frame.srcdoc =
        "<script>(function(){var p=" + enc + ";" +
        "var d=[0,200,550];for(var i=0;i<d.length;i++){(function(ms){setTimeout(function(){" +
        "for(var j=0;j<p.length;j++){try{parent.postMessage(p[j],'*');}catch(e){}}" +
        "},ms);})(d[i]);}})();<\/script>";
      internalWrite = false;

      var attach = function () {
        try {
          (document.body || document.documentElement).appendChild(frame);
        } catch (e) {}
      };
      if (document.body) { attach(); } else {
        try { document.addEventListener("DOMContentLoaded", attach); } catch (e) { attach(); }
      }
      // Pull it out as soon as delivery is done, so this iframe is not left on the page to disturb the evidence gathering that follows.
      setTimeout(function () { try { frame.remove(); } catch (e) {} }, 1500);
    }
  } catch (e) {}
})();
`

// interactionJS runs once the page has settled, to trigger the handlers that only run on a user
// action.
//
// In a headless browser the window has no real focus, so autofocus does not fire of its own
// accord; mouse events fire even less. The result is that payloads such as onfocus and
// onmouseover are plainly injected successfully and yet their execution cannot be confirmed, so
// they can only be recorded as probable. This step dispatches those events deliberately, raising
// them to confirmed.
//
// Only synthetic events are dispatched here, and only javascript: pseudo-protocol links are
// clicked, both of them deliberately. Clicking the links and buttons on a page indiscriminately
// would trigger navigations, form submissions and even delete operations, and that is something
// a scanner must absolutely never do.
const interactionJS = `
(function () {
  function each(sel, limit, fn) {
    try {
      var els = document.querySelectorAll(sel);
      for (var i = 0; i < els.length && i < limit; i++) {
        try { fn(els[i]); } catch (e) {}
      }
    } catch (e) {}
  }

  each("[onfocus],[onfocusin],[autofocus],input,textarea,select,button,a[href],[tabindex]", 120, function (el) {
    try { el.focus(); } catch (e) {}
    try { el.dispatchEvent(new Event("focus", { bubbles: false })); } catch (e) {}
    try { el.dispatchEvent(new Event("focusin", { bubbles: true })); } catch (e) {}
  });

  each("[onmouseover],[onmouseenter],[onmousemove],[onmousedown],[onclick]", 120, function (el) {
    var names = ["mouseover", "mouseenter", "mousemove", "mousedown"];
    for (var i = 0; i < names.length; i++) {
      try { el.dispatchEvent(new MouseEvent(names[i], { bubbles: true, cancelable: true })); } catch (e) {}
    }
  });

  each("details,[ontoggle]", 40, function (el) {
    try { el.open = true; } catch (e) {}
    try { el.dispatchEvent(new Event("toggle", { bubbles: false })); } catch (e) {}
  });

  each("[onerror],[onload],[oninput],[onchange],[onselect],[onwheel],[onanimationstart]", 80, function (el) {
    for (var i = 0; i < el.attributes.length; i++) {
      var n = el.attributes[i].name;
      if (n.length > 2 && n.slice(0, 2) === "on") {
        try { el.dispatchEvent(new Event(n.slice(2), { bubbles: true })); } catch (e) {}
      }
    }
  });

  // javascript: pseudo-protocol links. Clicking one only executes a script, it does not leave
  // the current page, so this is the only safe "real click".
  each("a[href^=\"javascript:\"],a[href^=\"JAVASCRIPT:\"]", 20, function (el) {
    try { el.click(); } catch (e) {}
  });
})();
`
