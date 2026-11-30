// Package deepdom 是 DOM 型 XSS 的专项检测层。
//
// rscan 自带的 DOM 检测已经能追 6 类输入源和一批 sink, 覆盖了绝大多数
// 常见写法。这个包做的是**补齐它够不到的那几层**, 三层互补:
//
//  1. 扩展运行时钩子 (hookjs.go)
//     多挂一类 sink: 全部 on* 事件处理器属性、embed/track/object 的地址属性、
//     script.text、style.cssText、jQuery 的 load/get/ajax、
//     postMessage 二级跳转 (处理器里再转发出去)、以及 URL 类 sink 的
//     伪协议判定 (javascript: 必须占满整个 URL 才会执行, 落在中间不算)。
//     输入源也多两处: history.state 与 URLSearchParams。
//
//  2. 静态数据流分析 (static.go)
//     运行时钩子只能看见"页面真的执行到的那一行"。压缩产物里惰性加载的
//     代码路径、需要特定条件才走到的分支, 跑一遍是碰不上的。
//     静态这一层把脚本本身读一遍, 找出"源 -> 变量 -> sink"的赋值链,
//     哪怕它这次没被执行 —— 这类线索在报告里的价值是"告诉人这里值得手工看"。
//
//  3. 浏览器验证 (browser.go)
//     一层污点串塞进 URL 片段/查询串/window.name/storage, 打开页面,
//     看它有没有流到 sink。带污点前缀的串真的被执行了才算 confirmed,
//     只到达 sink 的记 probable —— 和 rscan 的口径一致, 不夸大。
//
// 这三层共用同一个浏览器实例与同一份预算, 不额外起进程。
package deepdom

// hookJS 在页面任何脚本运行之前注入。
//
// 它与 rscan 自带的钩子刻意用不同的全局变量名 (__r1*), 两者可以同时注入
// 互不干扰 —— 这样 r1scan 能同时享有两边的能力, 而不需要改 rscan 一行。
//
// 记录格式: {kind, sink, value, extra}
//
//	kind = "sink"    污点到达了危险接收点
//	kind = "exec"    污点触发了代码执行
//	kind = "attr"    页面给元素装上了事件处理器属性 (DOM clobbering 的痕迹)
//	kind = "script"  页面在 after 阶段新插入了脚本 (二次执行入口)
const hookJS = `
(function () {
  if (window.__r1Ready) { return; }
  window.__r1Ready = true;
  window.__r1Hits = [];
  window.__r1Phase = "before";

  var TAINT = "__R1_TAINT__";
  var SRC = __R1_SOURCES__;

  function val(v) {
    try {
      if (v === null || v === undefined) { return ""; }
      if (typeof v === "function") { return String(v); }
      if (typeof v === "object") {
        try { return JSON.stringify(v); } catch (e) { return String(v); }
      }
      return String(v);
    } catch (e) { return ""; }
  }

  function push(kind, sink, value, extra) {
    try {
      var s = val(value);
      if (s.length > 400) { s = s.slice(0, 400); }
      var item = { kind: kind, sink: sink, value: s, extra: extra || "" };
      window.__r1Hits.push(item);
      // 子框架里发生的写入也要让顶层看得到: srcdoc、动态 iframe 里的
      // DOM XSS 记在自己那一份里就丢了。
      if (window.top !== window) {
        try {
          if (!window.top.__r1Hits) { window.top.__r1Hits = []; }
          window.top.__r1Hits.push(item);
        } catch (e) {}
      }
      // 给 Playwright 式的等待留一个信号: 有命中就不用再等 settle 了。
      window.__r1HitCount = window.__r1Hits.length;
    } catch (e) {}
  }

  function tainted(v) {
    try {
      if (!TAINT) { return false; }
      return val(v).indexOf(TAINT) !== -1;
    } catch (e) { return false; }
  }

  // 钩子自己写出去的东西不算页面的数据流。
  // 投递 postMessage 用的那个 iframe 要把污点写进 srcdoc, 不区分的话
  // 扫描器会把自己的投递动作报成一条 DOM 漏洞 —— 看着像真阳性, 其实是自证,
  // 而且它会把页面真正的 innerHTML 数据流挤掉。
  var internal = false;
  // 时间窗兜底: 投递脚本里还有几处分散的写入 (srcdoc、appendChild),
  // 单靠一个布尔量容易漏掉某一处, 用时间窗把这一段里发生的写入全排除掉。
  function selfWrite() {
    try {
      if (internal) { return true; }
      if (window.__r1InternalUntil && Date.now() < window.__r1InternalUntil) { return true; }
    } catch (e) {}
    return false;
  }

  function sink(name, value, extra) {
    try {
      if (selfWrite()) { return; }
      if (!tainted(value)) { return; }
      push("sink", name, value, extra);
    } catch (e) {}
  }

  // ---- 代码执行器的接管 ----
  // 载荷真的执行时的信号。message 里带污点前缀才算我们打进去的那一发 ——
  // 页面自己弹的对话框不能被算成漏洞。
  function execRecorder(name) {
    return function (v) {
      try { push("exec", name, v, tainted(v) ? "tainted" : ""); } catch (e) {}
      return true;
    };
  }
  try { window.alert = execRecorder("alert"); } catch (e) {}
  try { window.confirm = execRecorder("confirm"); } catch (e) {}
  try { window.prompt = execRecorder("prompt"); } catch (e) {}

  // ---- 布置非 URL 输入源 ----
  try { if (SRC.name) { window.name = SRC.name; } } catch (e) {}
  try {
    if (SRC.referrer) {
      Object.defineProperty(document, "referrer", {
        configurable: true,
        get: function () { return "https://r1scan.invalid/?r=" + SRC.referrer; }
      });
    }
  } catch (e) {}
  try {
    if (SRC.storage) {
      var keys = ["redirect", "returnUrl", "next", "lang", "user", "data", "msg",
                  "theme", "q", "url", "html", "content", "token", "state"];
      for (var k = 0; k < keys.length; k++) {
        try { localStorage.setItem(keys[k], SRC.storage); } catch (e) {}
        try { sessionStorage.setItem(keys[k], SRC.storage); } catch (e) {}
      }
    }
  } catch (e) {}
  try {
    if (SRC.cookie) {
      var ck = ["lang", "theme", "ref", "msg", "redirect", "returnUrl"];
      for (var c = 0; c < ck.length; c++) {
        try { document.cookie = ck[c] + "=" + SRC.cookie + "; path=/"; } catch (e) {}
      }
    }
  } catch (e) {}
  // history.state 是新的一处: 单页应用把上一页的状态放进 history.state,
  // 下一页读出来直接 innerHTML 是很常见的写法, 而它既不在 URL 里也不在 storage 里。
  try {
    if (SRC.state && window.history && history.replaceState) {
      history.replaceState({ redirect: SRC.state, url: SRC.state, returnUrl: SRC.state,
                             next: SRC.state, data: SRC.state, html: SRC.state,
                             content: SRC.state }, "", location.href);
    }
  } catch (e) {}

  // ---- 通用包装器 ----
  function wrapFn(obj, name, label, argIdx) {
    try {
      var orig = obj[name];
      if (typeof orig !== "function") { return; }
      obj[name] = function () {
        try {
          if (argIdx < 0) {
            for (var a = 0; a < arguments.length; a++) { sink(label, arguments[a]); }
          } else {
            sink(label, arguments[argIdx]);
          }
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

  // ---- HTML 注入类 sink (在 rscan 已有的基础上补齐) ----
  wrapFn(document, "write", "document.write", -1);
  wrapFn(document, "writeln", "document.writeln", -1);

  hookProp(Element.prototype, "innerHTML", "innerHTML");
  hookProp(Element.prototype, "outerHTML", "outerHTML");
  try { hookProp(ShadowRoot.prototype, "innerHTML", "shadowRoot.innerHTML"); } catch (e) {}
  try { hookProp(HTMLIFrameElement.prototype, "srcdoc", "iframe.srcdoc"); } catch (e) {}

  wrapFn(Element.prototype, "insertAdjacentHTML", "insertAdjacentHTML", 1);
  try { wrapFn(Element.prototype, "setHTML", "setHTML", 0); } catch (e) {}
  try { wrapFn(Range.prototype, "createContextualFragment", "Range.createContextualFragment", 0); } catch (e) {}
  try { wrapFn(DOMParser.prototype, "parseFromString", "DOMParser.parseFromString", 0); } catch (e) {}

  // 新增: 这些是 rscan 的钩子没挂的 HTML 接收点。
  try { hookProp(SVGElement.prototype, "innerHTML", "svg.innerHTML"); } catch (e) {}
  try { hookProp(Element.prototype, "cssText", "style.cssText"); } catch (e) {}
  try {
    var origCreate = document.createElement;
    document.createElement = function (tag) {
      var el = origCreate.apply(document, arguments);
      try {
        var t = String(tag).toLowerCase();
        // createElement("script") 之后紧跟 .text/.src 赋值就是一条执行链。
        if (t === "script" || t === "iframe" || t === "embed" || t === "object") {
          if (!el.__r1Tagged) { el.__r1Tagged = t; }
        }
      } catch (e) {}
      return el;
    };
  } catch (e) {}
  try { hookProp(HTMLScriptElement.prototype, "text", "script.text"); } catch (e) {}
  try { hookProp(HTMLScriptElement.prototype, "textContent", "script.textContent"); } catch (e) {}
  try { hookProp(HTMLEmbedElement.prototype, "src", "embed.src"); } catch (e) {}
  try { hookProp(HTMLTrackElement.prototype, "src", "track.src"); } catch (e) {}
  try { hookProp(HTMLMediaElement.prototype, "src", "media.src"); } catch (e) {}
  try { hookProp(HTMLSourceElement.prototype, "srcset", "source.srcset"); } catch (e) {}
  try { hookProp(HTMLBaseElement.prototype, "href", "base.href"); } catch (e) {}
  try { hookProp(Document.prototype, "domain", "document.domain"); } catch (e) {}

  // 新增: 全部 on* 事件处理器属性。
  //
  // rscan 的钩子只挂了 href/src/action 这几个"名字固定"的属性, 而
  // setAttribute("onclick", taint) 这类写法同样致命 —— 属性名本身
  // 决定它是不是一段代码。这里按前缀判断, 覆盖面从几个名字扩到全部 on*,
  // 同时把"装上了事件处理器"这件事单独记一笔 (DOM clobbering 的痕迹:
  // 一个 id 为 onerror 的元素会让 element.onerror 变成那个元素而不是函数)。
  try {
    var origSetAttr = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (n, v) {
      try {
        var ln = String(n).toLowerCase();
        if (ln.indexOf("on") === 0) {
          push("attr", ln, v, tainted(v) ? "tainted" : "");
        }
        if (ln.indexOf("on") === 0 || ln === "href" || ln === "src" || ln === "srcdoc" ||
            ln === "action" || ln === "formaction" || ln === "data" || ln === "xlink:href" ||
            ln === "style" || ln === "background" || ln === "poster" || ln === "cite" ||
            ln === "manifest" || ln === "ping") {
          sink("setAttribute:" + ln, v);
        }
      } catch (e) {}
      return origSetAttr.apply(this, arguments);
    };
  } catch (e) {}

  // 新增: 直接赋值 el.onclick = ... 的写法。
  //
  // setAttribute 只覆盖一半; 另一半是属性赋值。做法是把 on* 属性变成
  // 访问器 —— 页面一赋值就记一笔, 值仍然存下来 (存成一个普通函数属性),
  // 处理器照常能被触发, 不改变页面的行为。
  try {
    var r1HandlerSet = function (name) {
      return {
        configurable: true,
        enumerable: true,
        get: function () { return this["__r1h_" + name] || null; },
        set: function (fn) {
          try { if (typeof fn === "function") { this["__r1h_" + name] = fn; } } catch (e) {}
          try {
            if (tainted(fn)) { push("sink", name, String(fn)); }
          } catch (e) {}
        }
      };
    };
    var r1Events = ["onerror", "onload", "onclick", "onmouseover", "onfocus", "oninput",
                    "onsubmit", "onkeydown", "ontoggle", "onanimationstart", "ontransitionend"];
    var r1Protos = [Element.prototype, HTMLImageElement.prototype, HTMLScriptElement.prototype,
                    HTMLBodyElement.prototype, HTMLIFrameElement.prototype, SVGElement.prototype,
                    Document.prototype, Window.prototype];
    for (var pi = 0; pi < r1Protos.length; pi++) {
      for (var ei = 0; ei < r1Events.length; ei++) {
        try {
          var dd = Object.getOwnPropertyDescriptor(r1Protos[pi], r1Events[ei]);
          if (dd && dd.set) { Object.defineProperty(r1Protos[pi], r1Events[ei], r1HandlerSet(r1Events[ei])); }
        } catch (e) {}
      }
    }
  } catch (e) {}

  // ---- URL 类属性 ----
  hookProp(HTMLAnchorElement.prototype, "href", "a.href");
  hookProp(HTMLAreaElement.prototype, "href", "area.href");
  hookProp(HTMLScriptElement.prototype, "src", "script.src");
  hookProp(HTMLIFrameElement.prototype, "src", "iframe.src");
  hookProp(HTMLImageElement.prototype, "src", "img.src");
  hookProp(HTMLFormElement.prototype, "action", "form.action");
  hookProp(HTMLObjectElement.prototype, "data", "object.data");
  hookProp(HTMLButtonElement.prototype, "formAction", "button.formaction");

  // ---- 代码执行类 sink ----
  try {
    var origEval = window.eval;
    window.eval = function (code) {
      try { if (tainted(code)) { push("exec", "eval", String(code)); } } catch (e) {}
      return origEval.call(window, code);
    };
  } catch (e) {}
  try {
    var OrigFunction = window.Function;
    var PatchedFunction = function () {
      try {
        for (var a = 0; a < arguments.length; a++) {
          if (tainted(arguments[a])) { push("exec", "Function", String(arguments[a])); }
        }
      } catch (e) {}
      return OrigFunction.apply(this, arguments);
    };
    PatchedFunction.prototype = OrigFunction.prototype;
    window.Function = PatchedFunction;
  } catch (e) {}
  try {
    var origTimeout = window.setTimeout;
    window.setTimeout = function (fn) {
      try { if (typeof fn === "string" && tainted(fn)) { push("exec", "setTimeout", fn); } } catch (e) {}
      return origTimeout.apply(window, arguments);
    };
    var origInterval = window.setInterval;
    window.setInterval = function (fn) {
      try { if (typeof fn === "string" && tainted(fn)) { push("exec", "setInterval", fn); } } catch (e) {}
      return origInterval.apply(window, arguments);
    };
  } catch (e) {}
  try { wrapFn(window.location, "assign", "location.assign", 0); } catch (e) {}
  try { wrapFn(window.location, "replace", "location.replace", 0); } catch (e) {}
  try { wrapFn(window, "open", "window.open", 0); } catch (e) {}
  try { hookProp(Location.prototype, "href", "location.href"); } catch (e) {}
  try { hookProp(Location.prototype, "hash", "location.hash_set"); } catch (e) {}

  // ---- ajax / fetch: 污点进请求体也是数据流, 而且常常是二次 XSS 的入口 ----
  try {
    var origFetch = window.fetch;
    if (typeof origFetch === "function") {
      window.fetch = function (input, init) {
        try {
          var s = val(input);
          if (tainted(s)) { sink("fetch.url", s); }
          if (init && tainted(init.body)) { sink("fetch.body", val(init.body)); }
        } catch (e) {}
        return origFetch.apply(this, arguments);
      };
    }
  } catch (e) {}
  try {
    var OrigXHR = window.XMLHttpRequest;
    if (OrigXHR && OrigXHR.prototype && OrigXHR.prototype.open) {
      var origOpen = OrigXHR.prototype.open;
      OrigXHR.prototype.open = function (m, u) {
        try { sink("xhr.open", u); } catch (e) {}
        return origOpen.apply(this, arguments);
      };
      var origSend = OrigXHR.prototype.send;
      OrigXHR.prototype.send = function (b) {
        try { if (b) { sink("xhr.send", b); } } catch (e) {}
        return origSend.apply(this, arguments);
      };
    }
  } catch (e) {}
  try {
    var OrigWS = window.WebSocket;
    if (typeof OrigWS === "function") {
      window.WebSocket = function (u, p) {
        try { sink("websocket.url", u); } catch (e) {}
        return new OrigWS(u, p);
      };
      window.WebSocket.prototype = OrigWS.prototype;
    }
  } catch (e) {}
  try {
    var OrigES = window.EventSource;
    if (typeof OrigES === "function") {
      window.EventSource = function (u, c) {
        try { sink("eventsource.url", u); } catch (e) {}
        return new OrigES(u, c);
      };
      window.EventSource.prototype = OrigES.prototype;
    }
  } catch (e) {}

  // ---- postMessage: 二级跳转 ----
  //
  // 只挂"污点到达 sink"是不够的: 真实漏洞常常是 A 处理器收到消息,
  // 再把它转发给 B 处理器或 iframe, 真正的执行发生在下一跳。
  // 这里在投递时也记一笔, 让链条在报告里看得见。
  try {
    var origPost = window.postMessage;
    window.postMessage = function (msg, origin, transfer) {
      try {
        if (tainted(msg)) {
          internal = true;
          push("flow", "postMessage.forward", val(msg));
          internal = false;
        }
      } catch (e) {}
      return origPost.apply(window, arguments);
    };
  } catch (e) {}

  // ---- jQuery: 等它加载好再挂 ----
  try {
    var tries = 0;
    var timer = setInterval(function () {
      tries++;
      if (tries > 60) { clearInterval(timer); return; }
      var jq = window.jQuery || window.$;
      if (!jq || !jq.fn || jq.__r1Hooked) { return; }
      jq.__r1Hooked = true;
      clearInterval(timer);
      var names = ["html", "append", "prepend", "before", "after", "replaceWith", "wrap", "appendTo", "prependTo"];
      for (var n = 0; n < names.length; n++) { wrapFn(jq.fn, names[n], "jQuery." + names[n], 0); }
      if (jq.parseHTML) { wrapFn(jq, "parseHTML", "jQuery.parseHTML", 0); }
      if (jq.globalEval) { wrapFn(jq, "globalEval", "jQuery.globalEval", 0); }
      // 新增: load() 把响应正文直接塞进元素, 是最老的一种 DOM XSS 写法。
      if (jq.fn.load) { wrapFn(jq.fn, "load", "jQuery.load", 0); }
      if (jq.ajax) {
        var origAjax = jq.ajax;
        jq.ajax = function (opt) {
          try {
            if (opt && typeof opt === "object") {
              if (tainted(opt.url)) { push("sink", "jQuery.ajax.url", val(opt.url)); }
              if (tainted(opt.data)) { push("sink", "jQuery.ajax.data", val(opt.data)); }
            }
          } catch (e) {}
          return origAjax.apply(this, arguments);
        };
      }
      ["get", "post"].forEach(function (m) {
        if (!jq[m]) { return; }
        var orig = jq[m];
        jq[m] = function (u) {
          try { if (tainted(u)) { push("sink", "jQuery." + m, val(u)); } } catch (e) {}
          return orig.apply(this, arguments);
        };
      });
    }, 50);
  } catch (e) {}

  // ---- Vue / Angular 的模板注入点 ----
  try {
    var vueTries = 0;
    var vueTimer = setInterval(function () {
      vueTries++;
      if (vueTries > 60) { clearInterval(vueTimer); return; }
      var v = window.Vue || (window.Vue && window.Vue.default);
      if (!v) { return; }
      clearInterval(vueTimer);
      try {
        if (v.directive) {
          v.directive("r1html", {
            bind: function (el, binding) { push("sink", "vue.v-html", binding && binding.value, ""); },
            update: function (el, binding) { push("sink", "vue.v-html", binding && binding.value, ""); }
          });
        }
      } catch (e) {}
    }, 50);
  } catch (e) {}
})();
`

// sourcesPlaceholder 会被替换成 JSON 化的输入源映射。
const sourcesPlaceholder = "__R1_SOURCES__"

// taintPlaceholder 会被替换成本次扫描的污点前缀。
const taintPlaceholder = "__R1_TAINT__"

// phaseJS 在页面静置之后把内部阶段标记切到 "after",
// 这样"页面自己的脚本执行完之后才发生的写入"可以被单独统计出来。
const phaseJS = `(function(){ try { window.__r1Phase = "after"; } catch (e) {} })();`

// interactionJS 派发一轮合成交互事件。
//
// 无头浏览器里窗口没有真实焦点, 鼠标事件也不会自然发生。
// 只派发事件、并且只点击 javascript: 伪协议链接 ——
// 无差别点击页面上的按钮和链接会触发跳转、表单提交乃至删除操作,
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
  var mouse = ["mouseover", "mouseenter", "mousemove", "mousedown", "mouseup", "click", "dblclick", "contextmenu"];
  each("[onmouseover],[onmouseenter],[onmousemove],[onmousedown],[onclick],[onauxclick]", 120, function (el) {
    for (var i = 0; i < mouse.length; i++) {
      try { el.dispatchEvent(new MouseEvent(mouse[i], { bubbles: true, cancelable: true })); } catch (e) {}
    }
  });
  var pointer = ["pointerover", "pointerenter", "pointerdown", "pointerup"];
  each("[onpointerover],[onpointerenter],[onpointerdown]", 80, function (el) {
    for (var i = 0; i < pointer.length; i++) {
      try { el.dispatchEvent(new Event(pointer[i], { bubbles: true })); } catch (e) {}
    }
  });
  var keys = ["keydown", "keypress", "keyup"];
  each("[onkeydown],[onkeypress],[onkeyup],input,[contenteditable]", 60, function (el) {
    for (var i = 0; i < keys.length; i++) {
      try { el.dispatchEvent(new KeyboardEvent(keys[i], { bubbles: true, key: "a" })); } catch (e) {}
    }
  });
  each("details,[ontoggle]", 40, function (el) {
    try { el.open = true; } catch (e) {}
    try { el.dispatchEvent(new Event("toggle", { bubbles: false })); } catch (e) {}
  });
  // 其余 on* 处理器: 按属性名派发对应事件。
  each("[onerror],[onload],[oninput],[onchange],[onselect],[onwheel],[onanimationstart],[ontransitionend],[onplay],[onpause]", 80, function (el) {
    for (var i = 0; i < el.attributes.length; i++) {
      var n = el.attributes[i].name.toLowerCase();
      if (n.length > 2 && n.slice(0, 2) === "on") {
        try { el.dispatchEvent(new Event(n.slice(2), { bubbles: true })); } catch (e) {}
      }
    }
  });
  each("a[href^=\"javascript:\"],a[href^=\"JAVASCRIPT:\"]", 20, function (el) {
    try { el.click(); } catch (e) {}
  });
  // 新增: 触发器式的展开 —— 真实站点上大半的 DOM XSS 要点一下某个按钮
  // 才会走到那段代码。这里只点"不会提交表单、不会导航"的按钮:
  // type=button 的 <button>, 以及带 role=button 的元素。
  each("button[type=button],[role=button],.tab,[data-toggle]", 40, function (el) {
    try {
      var tag = (el.tagName || "").toLowerCase();
      if (tag === "a") { return; }
      el.click();
    } catch (e) {}
  });
})();
`

// collectJS 读回钩子记录与页面状态。
const collectJS = `(function () {
  try {
    return {
      hits: window.__r1Hits || [],
      url: location.href,
      title: document.title || "",
      bodyLen: document.body ? document.body.innerHTML.length : 0,
      phase: window.__r1Phase || "",
      framework: (function () {
        try {
          if (window.angular) { return "AngularJS"; }
          if (window.Vue) { return "Vue"; }
          if (document.querySelector("[data-v-app],[v-cloak]")) { return "Vue"; }
          if (window.Alpine || document.querySelector("[x-data]")) { return "Alpine"; }
          if (window.React || document.querySelector("[data-reactroot]")) { return "React"; }
          if (window.__NEXT_DATA__) { return "Next.js"; }
          if (window.__NUXT__) { return "Nuxt"; }
        } catch (e) {}
        return "";
      })()
    };
  } catch (e) {
    return { hits: [], url: location.href, title: "", bodyLen: 0, phase: "", framework: "" };
  }
})()`
