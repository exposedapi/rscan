// Run the whole of app.js inside node's vm (the DOM is entirely replaced by stubs), then call renderCover with an untrusted hostname and hand the rendered HTML back to the Go test for checking.
// Usage: node render_cover_harness.js <ui directory> <coverage record JSON>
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
  document: doc, localStorage: store, sessionStorage: store, navigator: { language: 'en' },
  fetch: () => Promise.reject(new Error('offline')), window: stub(), console, setTimeout, clearTimeout,
  requestAnimationFrame: () => 0, EventSource: function () { return stub(); },
  location: { hash: '', href: 'http://127.0.0.1/' }, history: stub(),
  URL, URLSearchParams, Set, Map, Promise, JSON, Math, Date, Number, String, Array, Object, Intl, Symbol, out: {},
};
vm.createContext(ctx);
vm.runInContext(i18n + '\n' + app, ctx);
ctx.covInput = cov;
vm.runInContext(`
renderCover({ scan: { state: 'done', target: 'https://t.example.com', opts: {}, summary: { pages: 10, requests: 100, coverage: covInput } }, caps: new Set() });
out.en = document.querySelector('#lvCover').innerHTML;
`, ctx);
process.stdout.write(JSON.stringify(ctx.out));
