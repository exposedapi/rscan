// 在 node 的 vm 里跑完整的 app.js (DOM 全部换成桩), 然后用不可信的主机名调用 renderCover, 把渲染出的 HTML 交回给 Go 测试检查。
// 用法: node render_cover_harness.js <ui 目录> <覆盖留档 JSON>
const fs = require('fs'), path = require('path'), vm = require('vm');
const dir = process.argv[2];
const cov = JSON.parse(process.argv[3]);
process.on('unhandledRejection', () => {});
const i18n = fs.readFileSync(path.join(dir, 'i18n.js'), 'utf8');
const app = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
function stub() {
  const f = function () {};
  return new Proxy(f, {
    get: (t, k) => (k === Symbol.toPrimitive ? () => '' : k === 'then' ? undefined : stub()),
    apply: () => stub(),
    set: () => true,
  });
}
const box = { innerHTML: '' };
const doc = {
  querySelector: (s) => (s === '#lvCover' ? box : s === '#cvGo' ? null : stub()),
  querySelectorAll: () => [], addEventListener() {}, documentElement: {}, getElementById: () => stub(),
};
const store = { getItem() { return null; }, setItem() {}, removeItem() {} };
const ctx = {
  document: doc, localStorage: store, sessionStorage: store, navigator: { language: 'zh-CN' },
  fetch: () => Promise.reject(new Error('offline')), window: stub(), console, setTimeout, clearTimeout,
  requestAnimationFrame: () => 0, EventSource: function () { return stub(); },
  location: { hash: '', href: 'http://127.0.0.1/' }, history: stub(),
  URL, URLSearchParams, Set, Map, Promise, JSON, Math, Date, Number, String, Array, Object, Intl, Symbol, out: {},
};
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + app, ctx);
ctx.covInput = cov;
vm.runInContext(`
for (const lang of ['zh', 'en']) {
  setLang(lang);
  renderCover({ scan: { state: 'done', target: 'https://t.example.com', opts: {}, summary: { pages: 10, requests: 100, coverage: covInput } }, caps: new Set() });
  out[lang] = document.querySelector('#lvCover').innerHTML;
}
`, ctx);
process.stdout.write(JSON.stringify(ctx.out));
