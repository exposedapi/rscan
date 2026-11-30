package verify

import (
	"encoding/json"
	"strings"
)

// taintPlaceholder 会在运行时被替换成本次扫描的污点前缀。
const taintPlaceholder = "__RSCAN_TAINT__"

// sourcesPlaceholder 会被替换成"输入源 -> 污点串"的映射。
const sourcesPlaceholder = "__RSCAN_SOURCES__"

// SourceTaints 描述要往各个非 URL 输入源里写入的污点。
//
// URL 里的污点由访问地址直接带入, 而下面这几个源必须在页面脚本跑起来之前
// 先布置好, 否则页面读到的是空值, 这条数据流就永远测不出来。
type SourceTaints struct {
	// Name 写入 window.name。跨页面保留, 是经典的可控输入。
	Name string `json:"name,omitempty"`
	// Referrer 覆盖 document.referrer 的返回值。
	Referrer string `json:"referrer,omitempty"`
	// Message 在页面加载后通过 postMessage 投递。
	Message string `json:"message,omitempty"`
	// MessageShapes 是照着页面自己的处理器构造出的消息。
	//
	// 通用探针只发一个字符串和一个固定形状的对象, 而真实处理器普遍先做
	// 一道结构校验 —— if (e.data.action !== "save") return; ——
	// 通用探针连那条分支都进不了, 后面的数据流一点都测不出来。
	// 这里装的是照着脚本里读出的字段名和门槛值拼出来的消息,
	// 污点放在非门槛字段上, 门槛字段填它要求的值。
	MessageShapes []map[string]string `json:"messageShapes,omitempty"`
	// Storage 写入 localStorage 与 sessionStorage。
	Storage string `json:"storage,omitempty"`
	// Cookie 写入 document.cookie。
	Cookie string `json:"cookie,omitempty"`
}

// Empty 判断是否没有任何非 URL 源需要布置。
func (s SourceTaints) Empty() bool {
	return s.Name == "" && s.Referrer == "" && s.Message == "" &&
		s.Storage == "" && s.Cookie == "" && len(s.MessageShapes) == 0
}

// buildHook 把污点前缀与输入源映射填进钩子脚本。
// 前缀为空表示只做执行确认, 不追踪数据流。
func buildHook(taint string, src SourceTaints) string {
	js := strings.ReplaceAll(hookJS, taintPlaceholder, taint)
	b, err := json.Marshal(src)
	if err != nil {
		b = []byte("{}")
	}
	return strings.ReplaceAll(js, sourcesPlaceholder, string(b))
}

// hookJS 在页面任何脚本运行之前注入。
//
// 它做三件事:
//
//  1. 接管 alert/confirm/prompt。payload 执行时会调用 alert(令牌), 这里把令牌记下来,
//     同时避免弹出真实对话框把浏览器卡住。
//  2. 布置非 URL 的输入源。window.name、document.referrer、postMessage、
//     storage、cookie 都是页面可读的可控数据, 必须在页面脚本跑起来之前先写好。
//  3. 钩住会把字符串当 HTML 或代码处理的全部 DOM sink。污点流进其中任何一个,
//     就说明用户可控数据到达了危险位置 —— 这是 DOM 型 XSS 的判定依据。
//     纯前端的漏洞在服务端响应里完全看不到, 只能在浏览器运行时抓。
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
      // 同时往顶层窗口记一份。
      //
      // 钩子会被注入到每一个框架, 但结果读的是顶层窗口的数组。
      // srcdoc 或动态 iframe 里执行的载荷, 记在自己那一份里就丢了 ——
      // 同源的情况下往上写一份, 跨框架的执行才能被看到。
      if (window.top !== window) {
        try {
          if (!window.top.__rscanHits) { window.top.__rscanHits = []; }
          window.top.__rscanHits.push(item);
        } catch (e) {}
      }
    } catch (e) {}
  }

  // 原型链污染: 不光要知道"被污染了", 还要知道"是谁污染的"。
  //
  // 只报"Object.prototype 被写入"的价值很有限 —— 使用者拿着这条还得自己
  // 去翻一兆的打包产物找污染点。而这件事机器做起来比人快得多:
  // 在标记名上装一个 setter, 写入发生时把调用栈记下来, 污染源就自己跳出来了。
  //
  // setter 必须把值真的存下来 (定义成自有属性), 否则后面那句
  // ({})["__rscanPP__"] !== undefined 的判定会永远为假, 污染反而测不出来。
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

  // internalWrite 为真时, 当前这次写入是钩子自己干的, 不是页面干的。
  //
  // 投递 postMessage 用的那个 iframe 要把污点写进 srcdoc, 而 srcdoc 本身就是
  // 被监控的 sink。不区分的话, 扫描器会把自己的投递动作报成一条 DOM 漏洞 ——
  // 实测正是如此: /dom/message 上报出 "postMessage -> iframe.srcdoc",
  // 看着像真阳性, 其实是自证; 更糟的是它把页面真正的 innerHTML 数据流挤掉了,
  // 那条才是该报的。
  var internalWrite = false;

  function sink(name, value) {
    try {
      if (!TAINT || internalWrite) { return; }
      var s = String(value);
      if (s.indexOf(TAINT) !== -1) { record("sink:" + name, s); }
    } catch (e) {}
  }

  // ---- 对话框: payload 执行的信号 ----
  var dialogs = ["alert", "confirm", "prompt"];
  for (var i = 0; i < dialogs.length; i++) {
    (function (n) {
      try { window[n] = function (v) { record("exec:" + n, v === undefined ? "" : v); return true; }; } catch (e) {}
    })(dialogs[i]);
  }

  // ---- 布置非 URL 输入源 ----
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

  // ---- HTML 注入类 sink ----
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

  // setAttribute 是最容易被忽略的一条: 属性名本身决定危险与否,
  // 把用户数据写进 onerror 或 href 和写进 innerHTML 一样致命。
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

  // ---- 会被当成 URL 的属性赋值 ----
  hookProp(HTMLAnchorElement.prototype, "href", "a.href");
  try { hookProp(HTMLScriptElement.prototype, "src", "script.src"); } catch (e) {}
  try { hookProp(HTMLIFrameElement.prototype, "src", "iframe.src"); } catch (e) {}
  try { hookProp(HTMLImageElement.prototype, "src", "img.src"); } catch (e) {}
  try { hookProp(HTMLFormElement.prototype, "action", "form.action"); } catch (e) {}
  try { hookProp(HTMLObjectElement.prototype, "data", "object.data"); } catch (e) {}

  // ---- 代码执行类 sink ----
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

  // ---- 跳转类 sink: javascript: 伪协议可直接执行 ----
  try {
    wrapFn(window.location, "assign", "location.assign", 0);
    wrapFn(window.location, "replace", "location.replace", 0);
    wrapFn(window, "open", "window.open", 0);
  } catch (e) {}
  try { hookProp(Location.prototype, "href", "location.href"); } catch (e) {}

  // ---- jQuery: 等它加载好再挂 ----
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

  // ---- postMessage 源: 必须从外来源投递 ----
  //
  // 这里刻意不用 window.postMessage(...) 直接发给自己。
  // 自己发给自己时 e.origin 就是页面自身的源, 任何来源白名单都会放行,
  // 于是凡是"监听 message 再做危险操作"的页面都会被报成漏洞, 不管它校验得多严。
  //
  // 实测吃过亏: bns.example.com 上报出 postMessage -> eval 的高危, 而那段代码
  // (milo.js) 在 eval 之前是查来源的, 白名单只放行 *.example.com, 正则也写对了。
  // 浏览器里对照过 —— 同源发过去 eval 会执行, 换成外来源就被挡在门外。
  // 真实攻击者拿不到 example.com 的源, 那条"漏洞"根本打不通。
  //
  // 改法是用一个 sandbox 且不带 allow-same-origin 的 iframe 当发送方,
  // 它的源是 "null", 等同于一个外部站点。这样:
  //   不校验来源的页面 —— 照样收得下, 真漏洞一条不少;
  //   校验来源的页面 —— 挡住, 我们也就不会再报。
  //
  // 代价要说清楚: 像 indexOf("example.com") 这种弱校验能被 example.com.evil.com 绕过,
  // 但它会挡住 "null", 于是我们不报 —— 这类漏报换来的是整类误报的消失。
  // 想覆盖它得有一个真实的攻击者域名, 扫描器造不出来。
  try {
    if (SRC.message) {
      var payloads = [
        SRC.message,
        { data: SRC.message, type: "message", message: SRC.message }
      ];
      // 照着页面自己的处理器拼出来的消息排在后面一起投。
      //
      // 上面两条是通用形状, 碰上"先校验结构再干活"的处理器一条都进不去。
      // 这几条是按脚本里读出的字段名和门槛值拼的, 门槛字段填它要求的值,
      // 其余字段放污点 —— 这样才谈得上走进那条分支。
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

      // 投递几次。页面的监听器可能在 DOMContentLoaded 之后才装上,
      // 只投一次容易赶在它前面, 数据流就测不出来。
      // 污点串里带着 <x> 这类探针字符, 拼进 srcdoc 之前要把尖括号转义掉,
      // 否则一个 </script 就能把这段投递脚本提前截断。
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
      // 投完就撤, 别把这个 iframe 留在页面上影响后面的取证。
      setTimeout(function () { try { frame.remove(); } catch (e) {} }, 1500);
    }
  } catch (e) {}
})();
`

// interactionJS 在页面静置之后执行, 用来触发那些需要用户操作才会跑的处理器。
//
// 无头浏览器里窗口没有真实焦点, autofocus 不会自然触发; 鼠标事件更不会。
// 结果就是 onfocus 和 onmouseover 这类 payload 明明注入成功了, 却确认不了执行,
// 只能记成 probable。这一步把这些事件主动派发一遍, 把它们提升到 confirmed。
//
// 这里刻意只派发合成事件, 并且只点击 javascript: 伪协议链接。
// 无差别点击页面上的链接和按钮会触发跳转、表单提交乃至删除操作,
// 那是扫描器绝对不能做的事。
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

  // javascript: 伪协议链接。点击它只会执行脚本, 不会离开当前页面,
  // 所以这是唯一安全的"真实点击"。
  each("a[href^=\"javascript:\"],a[href^=\"JAVASCRIPT:\"]", 20, function (el) {
    try { el.click(); } catch (e) {}
  });
})();
`
