'use strict';

// The credential is read from the address bar once and stored, then wiped off the address bar --
// if it stayed there, shared screenshots and the browser history would both carry it out.
const TOKEN = (() => {
  const u = new URL(location.href);
  const t = u.searchParams.get('token');
  if (t) {
    sessionStorage.setItem('rscan_token', t);
    u.searchParams.delete('token');
    history.replaceState(null, '', u.pathname + u.search + u.hash);
    return t;
  }
  return sessionStorage.getItem('rscan_token') || '';
})();

const $ = (s, r = document) => r.querySelector(s);
const main = $('#main');
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    headers: { 'X-Rscan-Token': TOKEN, 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  const ct = r.headers.get('content-type') || '';
  const body = ct.includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw new Error((body && body.error) || ('HTTP ' + r.status));
  return body;
}

// When findings arrive in batches the toast pops many times in a row. The toast itself is a
// fixed-positioned element, every class change means compositing another layer, and popping it
// dozens of times in a row drags rendering down just the same.
// At most one toast per half second; the few that get dropped are all in the list below anyway.
let lastToast = 0;
let toastTimer;
function toast(msg, isErr) {
  const now = Date.now();
  if (!isErr && now - lastToast < 500) return;
  lastToast = now;
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = 'toast'), 2800);
}

const state = { view: 'new', scanId: null, es: null, meta: null };

// ---------- navigation ----------
function paintChrome() {
  document.querySelectorAll('nav button').forEach((b) => {
    const lbl = b.querySelector('.lbl');
    if (lbl) lbl.textContent = t('nav_' + b.dataset.v);
    b.classList.toggle('on', b.dataset.v === state.view);
  });
}

function go(view, id) {
  if (state.es) { state.es.close(); state.es = null; }
  conBuf = []; conEl = null; statsDirty = null; fdBuf = [];
  state.view = view;
  if (id !== undefined) state.scanId = id;
  paintChrome();
  render();
}

function render() {
  if (state.locked) return viewLocked();
  if (state.view === 'new') return viewNew();
  if (state.view === 'live') return viewLive();
  if (state.view === 'history') return viewHistory();
}

// ---------- new scan ----------
const DEFAULTS = { depth: 3, maxPages: 5000, maxRequests: 60000, rate: 20, concurrency: 10, pagesPerHost: 200,
  // the five adjustable fixed caps (the defaults are the same set as the Go side's crawler.Default*,
  // pinned by defaults_test); deepFetches defaults to 0 = derived from the request budget
  // automatically, shown as an empty input.
  deepFetches: 0, deepPerHost: 30, sitemapEntries: 500, hostEntries: 15, hostEntriesTotal: 300 };
// the largest value these five caps accept (the same set as the Go side's crawler.Max*Opt; the backend validates them too).
const CAP_MAX = { deepFetches: 5000, deepPerHost: 500, sitemapEntries: 50000, hostEntries: 200, hostEntriesTotal: 5000 };
const CAP_KEYS = Object.keys(CAP_MAX);
const ADV_KEYS = ['depth', 'maxPages', 'maxRequests', 'rate', 'concurrency', 'pagesPerHost', ...CAP_KEYS];
const ADV_LABEL = {
  depth: 'f_depth', maxPages: 'f_maxpages', maxRequests: 'f_maxreq',
  rate: 'f_rate', concurrency: 'f_conc', pagesPerHost: 'f_pph',
  deepFetches: 'f_deepf', deepPerHost: 'f_deepp', sitemapEntries: 'f_smap',
  hostEntries: 'f_hostn', hostEntriesTotal: 'f_hostt',
};
const FLAG_KEYS = ['wildcard', 'noBrowser', 'noPassive', 'noPath', 'noCombo', 'sequential', 'parallelDom'];
const FLAG_LABEL = {
  wildcard: 'opt_wildcard', noBrowser: 'opt_nobrowser', noPassive: 'opt_nopassive',
  noPath: 'opt_nopath', noCombo: 'opt_nocombo', sequential: 'opt_sequential',
  parallelDom: 'opt_pdom',
};
// the switches that need a few more words: shown on mouse hover.
const FLAG_TIP = { parallelDom: 'opt_pdom_tip' };

// form draft: what was typed survives switching pages and coming back.
//
// Memory only; refreshing the page goes back to the defaults -- not writing it to disk is
// deliberate: once a parameter has been fat-fingered (the history holds records like 31 and 311,
// digits appended after the pre-filled 3), storing it would carry it into every later scan,
// which is far worse than losing the draft.
//
// The whole draft is cleared once a scan has started successfully, matching the original "every
// time is a blank form": switches like wildcard and do-not-start-the-browser, which change the
// reach and the coverage of the scan, must not be carried silently into the next scan.
//
// The cookie is a login session and is only valid for the target it was typed for. Clear it as
// soon as the target changes (cookieFor remembers whose it is), otherwise after "scan it again"
// the target gets changed to another site and site A's session is sent verbatim to site B.
const draft = { target: '', cookie: '', cookieFor: '', adv: {}, flags: {}, notice: false };
const resetDraft = () => {
  draft.target = ''; draft.cookie = ''; draft.cookieFor = '';
  draft.adv = {}; draft.flags = {}; draft.notice = false;
};

function viewNew() {
  const cur = (k) => (draft.adv[k] !== undefined ? draft.adv[k] : DEFAULTS[k]);
  // empty (the input was cleared) means the default, and does not count as modified.
  const anyMod = ADV_KEYS.some((k) => String(cur(k)).trim() !== '' && String(cur(k)) !== String(DEFAULTS[k]));
  main.innerHTML = `
  <div class="head"><div>
    <h1>${esc(t('new_title'))}</h1>
    <div class="sub">${esc(t('new_sub'))}</div>
  </div></div>

  ${draft.notice ? `<div class="note" style="margin:0 0 16px">${esc(t('rerun_filled'))}</div>` : ''}
  <div class="card">
    <label for="target">${esc(t('new_target'))}</label>
    <div class="target-row">
      <input id="target" type="text" placeholder="${esc(t('new_placeholder'))}" value="${esc(draft.target)}" autofocus>
      <button class="btn" id="go">${esc(t('new_start'))}</button>
    </div>

    <div class="checks">
      ${FLAG_KEYS.map((k) => chk(k, t(FLAG_LABEL[k]))).join('')}
    </div>

    <details class="adv"${anyMod || draft.notice || draft.cookie ? ' open' : ''}>
      <summary>${esc(t('adv'))}</summary>
      <div class="advbar">
        <span class="muted">${esc(t('adv_hint'))}</span>
        <a href="#" id="advReset" style="display:none">${esc(t('adv_reset'))}</a>
      </div>
      <div class="grid">
        ${num('depth', t('f_depth'), cur('depth'))}
        ${num('maxPages', t('f_maxpages'), cur('maxPages'))}
        ${num('maxRequests', t('f_maxreq'), cur('maxRequests'))}
        ${num('rate', t('f_rate'), cur('rate'))}
        ${num('concurrency', t('f_conc'), cur('concurrency'))}
        ${num('pagesPerHost', t('f_pph'), cur('pagesPerHost'), t('f_pph_hint'))}
      </div>
      <div class="advbar"><span class="muted">${esc(t('cap_intro'))}</span></div>
      <div class="grid">
        ${CAP_KEYS.map((k) => num(k, t(ADV_LABEL[k]), cur(k), t(ADV_LABEL[k] + '_hint'))).join('')}
      </div>
      <div style="margin-top:14px">
        <label for="cookie">${esc(t('f_cookie'))}</label>
        <input id="cookie" type="text" placeholder="name=value; other=value" value="${esc(draft.cookie)}">
      </div>
    </details>
  </div>

  <div class="note" style="margin-top:18px">${t('new_note')}</div>
  <div id="recent"></div>`;
  draft.notice = false;

  $('#go').addEventListener('click', startScan);
  $('#target').addEventListener('keydown', (e) => { if (e.key === 'Enter') startScan(); });
  $('#target').addEventListener('input', (e) => {
    draft.target = e.target.value;
    // the target changed, so the login session no longer applies: clear it and say so, do not let
    // it follow along silently to another site.
    if (draft.cookie && draft.cookieFor && draft.target.trim() !== draft.cookieFor) {
      draft.cookie = ''; draft.cookieFor = '';
      $('#cookie').value = '';
      toast(t('cookie_cleared'), true);
    }
  });
  $('#cookie').addEventListener('input', (e) => {
    draft.cookie = e.target.value;
    draft.cookieFor = draft.target.trim();
  });
  document.querySelectorAll('.chk').forEach((l) => {
    const i = l.querySelector('input');
    const sync = () => l.classList.toggle('on', i.checked);
    i.addEventListener('change', () => { sync(); draft.flags[i.id] = i.checked; });
    sync();
  });

  const paintAdv = () => {
    const mod = ADV_KEYS.filter((k) => {
      const el = $('#' + k);
      const changed = !!el && el.value.trim() !== '' && el.value.trim() !== el.dataset.def;
      if (el) el.classList.toggle('mod', changed);
      return changed;
    });
    $('#advReset').style.display = mod.length ? '' : 'none';
  };
  document.querySelectorAll('.adv input[type=number]').forEach((el) => {
    el.addEventListener('input', () => { draft.adv[el.id] = el.value; paintAdv(); });
    // select the whole thing on focus: the input is pre-filled with the default value, and
    // without the selection typing straight away appends to it, turning 3 into 31 -- which has
    // already happened several times.
    let fresh = false;
    el.addEventListener('focus', () => { fresh = true; el.select(); });
    el.addEventListener('mouseup', (e) => { if (fresh) { e.preventDefault(); fresh = false; } });
  });
  $('#advReset').addEventListener('click', (e) => {
    e.preventDefault();
    draft.adv = {};
    // the deep-mining global quota defaults to "auto": the input goes back to empty, it does not write a 0.
    ADV_KEYS.forEach((k) => { const el = $('#' + k); if (el) el.value = k === 'deepFetches' ? '' : DEFAULTS[k]; });
    paintAdv();
  });
  paintAdv();
  loadRecent();
}

const chk = (id, label) =>
  `<label class="chk"${FLAG_TIP[id] ? ` title="${esc(t(FLAG_TIP[id]))}"` : ''}>` +
  `<input type="checkbox" id="${id}"${draft.flags[id] ? ' checked' : ''}>` +
  `<span>${esc(label)}</span></label>`;
// rate allows a decimal (0.5 per second is reasonable too), the rest are all positive integers.
const num = (id, label, cur, hint) => {
  const isRate = id === 'rate';
  // the deep-mining global quota defaults to "auto" (0): leave the input empty with a placeholder hint, rather than parking a 0 there.
  const auto = id === 'deepFetches' && Number(cur) === 0;
  const cap = CAP_MAX[id] ? ` max="${CAP_MAX[id]}"` : '';
  return `<div><label for="${id}">${esc(label)}</label>
    <input id="${id}" type="number" min="${isRate ? '0.1' : '1'}"${cap} step="${isRate ? 'any' : '1'}"
      inputmode="${isRate ? 'decimal' : 'numeric'}" value="${auto ? '' : esc(cur)}"${auto ? ` placeholder="${esc(t('f_auto'))}"` : ''} data-def="${DEFAULTS[id]}">
    ${hint ? `<div class="hint">${esc(hint)}</div>` : ''}</div>`;
};

// parameter cap: the backend takes an integer of 32 bits or more, and anything larger turns into
// a form like "1e+21" over JSON that Go cannot parse, reporting an error nobody can read.
// 2.1 billion is far beyond any reasonable value.
const MAX_PARAM = 2147483647;

// readAdvanced reads the advanced parameters; on an invalid one it reports the error right there,
// stays on that input, and returns null.
//
// It used to be Number(v) || the default value: a 0 silently became the default, a decimal was
// turned away by the backend with a 400 nobody could read, and a negative number was silently
// ignored by the backend -- the user thought it was set when it was not.
// Leaving it empty still means "use the default value"; that part is kept.
function readAdvanced() {
  const out = {};
  for (const k of ADV_KEYS) {
    const el = $('#' + k);
    if (!el) continue;
    const raw = String(el.value).trim();
    // when something malformed like 1e or +5 is typed into <input type=number>, value becomes an
    // empty string even though the input plainly still shows it -- this is not "empty", it has to
    // be reported as invalid input.
    const junk = el.validity && el.validity.badInput;
    if (raw === '' && !junk) { out[k] = DEFAULTS[k]; continue; }
    const n = Number(raw);
    const isRate = k === 'rate';
    // the deep-mining global quota may be written as an explicit 0 (= auto), the rest must all be greater than 0.
    const zeroOk = k === 'deepFetches' && n === 0;
    const bad = junk || !Number.isFinite(n) || (n <= 0 && !zeroOk) || (!isRate && !Number.isInteger(n)) ||
      (isRate && n < 0.1);
    const tooBig = !bad && n > MAX_PARAM;
    // each of the five fixed caps has its own max value (larger is meaningless, and the backend rejects it just the same).
    const overCap = !bad && !tooBig && CAP_MAX[k] !== undefined && n > CAP_MAX[k];
    if (bad || tooBig || overCap) {
      const det = $('details.adv');
      if (det) det.open = true;
      toast(overCap ? t('bad_cap', t(ADV_LABEL[k]), Number(CAP_MAX[k]).toLocaleString())
        : tooBig ? t('bad_big', t(ADV_LABEL[k])) : t('bad_num', t(ADV_LABEL[k]), isRate), true);
      el.focus();
      return null;
    }
    out[k] = n;
  }
  return out;
}

// loadRecent sits below the new-scan page and lists the last few scans.
//
// It is both a common entry point -- the same target often has to be scanned over and over --
// and a way to keep the lower half of this page from sitting empty; a page with nothing but an
// input box looks unfinished.
async function loadRecent() {
  try {
    const list = (await api('/api/scans')).slice(0, 5);
    const box = $('#recent');
    if (!list.length || !box) return;
    box.innerHTML = `
      <div class="head" style="margin:30px 0 12px">
        <h1 style="font-size:15px">${esc(t('recent'))}</h1>
        <a href="#" id="allScans" class="muted">${esc(t('see_all'))}</a>
      </div>
      <table><tbody>${list.map((s) => `
        <tr class="click" data-id="${esc(s.id)}">
          <td style="font-family:var(--mono);font-size:12.5px;color:var(--fg)">${esc(s.target)}</td>
          <td style="width:104px">${statePill(s.state)}</td>
          <td style="width:116px">${sevBadges(s.severity)}</td>
          <td style="width:146px" class="muted">${new Date(s.started).toLocaleString()}</td>
        </tr>`).join('')}</tbody></table>`;
    box.querySelectorAll('tr.click').forEach((tr) =>
      tr.addEventListener('click', () => go('live', tr.dataset.id)));
    $('#allScans').addEventListener('click', (e) => { e.preventDefault(); go('history'); });
  } catch { /* on first start there is no history; it is fine for this block not to appear */ }
}

const statePill = (st) =>
  `<span class="pill ${st}"><span class="dot"></span>${esc(t('state_' + st) || st)}</span>`;

function sevBadges(sev) {
  const bits = ['critical', 'high', 'medium', 'low']
    .filter((k) => sev && sev[k]).map((k) => `<span class="sev ${k}">${sev[k]}</span>`);
  return bits.join(' ') || `<span class="muted">${esc(t('no_findings'))}</span>`;
}

async function startScan() {
  const btn = $('#go');
  // Enter does not go through the button's disabled state, so a key repeat or two presses in a row would each send a request, burning the free tier's daily count for nothing.
  if (!btn || btn.disabled) return;
  const target = $('#target').value.trim();
  if (!target) { toast(t('need_target'), true); return; }
  // stop right here on an invalid parameter, with the button still clickable -- disabling before validating would leave the button dead once the error had been reported.
  const adv = readAdvanced();
  if (!adv) return;
  const body = { target, cookie: ($('#cookie') || {}).value || '', ...adv };
  FLAG_KEYS.forEach((k) => { const el = $('#' + k); if (el) body[k] = el.checked; });
  // there is no await between validating and disabling, so even two clicks in a row only send one request.
  btn.disabled = true; btn.textContent = t('new_starting');
  try {
    const r = await api('/api/scans', { method: 'POST', body: JSON.stringify(body) });
    resetDraft();
    await loadMeta();
    go('live', r.id);
  } catch (e) {
    toast(e.message, true);
    btn.disabled = false; btn.textContent = t('new_start');
  }
}

// ---------- live view ----------
function viewLive() {
  if (!state.scanId) {
    main.innerHTML = emptyBox(t('live_empty_t'), t('live_empty_s'));
    return;
  }
  main.innerHTML = `
  <div class="head">
    <div><h1 id="lvTarget">…</h1><div class="sub" id="lvSub"></div><div class="chips" id="lvOpts"></div></div>
    <div style="display:flex;gap:8px;align-items:center">
      <span id="lvState"></span>
      <button class="btn ghost" id="lvStop">${esc(t('stop'))}</button>
    </div>
  </div>
  <div id="lvCover"></div>
  <div class="stats" id="lvStats"></div>
  <div class="console" id="lvConsole"></div>
  <div class="head" style="margin:24px 0 12px">
    <h1 style="font-size:15px">${esc(t('findings'))}</h1>
    <span class="muted" id="lvCount"></span>
  </div>
  <div id="lvFindings"></div>`;

  $('#lvStop').addEventListener('click', async () => {
    try { await api(`/api/scans/${state.scanId}/stop`, { method: 'POST' }); toast(t('stop_asked')); }
    catch (e) { toast(e.message, true); }
  });

  const live = {
    counts: { crit: 0, high: 0, med: 0, low: 0 }, findings: 0,
    pages: 0, probes: 0,
    // the same finding arrives by two routes: the history the detail endpoint gives, and the
    // historical events SSE replays. Dedupe by sequence number, otherwise every one of them
    // shows up twice on the page.
    seen: new Set(),
    // the number nodes of the stat cards, cached once they have been drawn the first time.
    cells: null,
    // the whole record the detail endpoint gives (including the parameters this scan actually used), and the caps already reached while it is running.
    scan: null,
    caps: new Set(),
  };
  const con = $('#lvConsole');
  let pinned = true;
  let warnRun = false; // inside a stretch of engine reminder
  con.addEventListener('scroll', () => {
    pinned = con.scrollTop + con.clientHeight >= con.scrollHeight - 30;
  });
  drawStats(live);
  showWaiting();

  // the detail is fetched asynchronously: while it is being fetched the user may already have
  // switched over to look at another scan.
  // Without checking for that, A's title, parameters and coverage notice get written onto B's page.
  const scanId = state.scanId;
  const stale = () => state.scanId !== scanId || state.view !== 'live';

  api('/api/scans/' + scanId).then((s) => {
    if (stale()) return;
    $('#lvTarget').textContent = s.target;
    $('#lvSub').textContent = new Date(s.started).toLocaleString();
    live.scan = s;
    (s.capHits || []).forEach((k) => live.caps.add(k));
    // the parameters and the coverage notice are extra information: whatever goes wrong with them must not drag the drawing of the findings list below down with it.
    try {
      $('#lvOpts').innerHTML = optsChips(s.opts);
      renderCover(live);
    } catch (e) { console.error(e); }
    setState(s.state);
    // progress events are not written to disk (tens of thousands of them in one big scan), so the
    // live counters are empty when looking at a past scan.
    // Fill them in from the recorded summary, otherwise it shows as "pages 0 injection points 0", as if nothing had been done.
    if (s.summary) {
      live.pages = s.summary.pages || 0;
      live.probes = s.summary.injection_points || 0;
    }
    (s.findings || []).forEach((f, i) => addFinding(f, i + 1, live));
    drawStats(live);
    settleConsole(s.state);
  }).catch((e) => toast(e.message, true));

  const es = new EventSource(`/api/scans/${scanId}/stream?token=${encodeURIComponent(TOKEN)}`);
  state.es = es;
  es.onmessage = (m) => {
    let ev; try { ev = JSON.parse(m.data); } catch { return; }
    const d = ev.data || {};
    if (ev.kind === 'log') {
      // the lines that start with Hint / Warning / Caution are the engine's cap reminders, in a conspicuous colour: in a screen full of progress they scroll away very easily.
      // A reminder is always "one heading line + a few indented explanation lines", and the explanation lines change colour along with the heading.
      const txt = ev.text || '';
      if (/^(Hint|Warning|Caution):/.test(txt)) warnRun = true;
      else if (!(warnRun && /^\s{4,}\S/.test(txt))) warnRun = false;
      if (txt) line(con, 'log ' + (warnRun ? 'warn' : ''), '', txt, '', pinned);
    } else if (ev.kind === 'cap') {
      // a cap was reached: that line in the console gets flushed away, so leave a notice at the top of the page here that cannot scroll away.
      live.caps.add(ev.text);
      try { renderCover(live); } catch (e) { console.error(e); }
    } else if (ev.kind === 'crawl') {
      live.pages = d.done;
      line(con, '', t('tag_crawl'), `${d.done}/${d.queued}  ${d.url}`, tResult(d.note), pinned);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'probe') {
      // take the maximum instead of assigning directly: detection runs in several stages
      // (per-parameter reconnaissance, multi-parameter combos, DOM), and each stage counts again
      // from one. With a direct assignment, the end of the scan would show the two or three of
      // that last stage, which looks as if the whole scan had been for nothing.
      if (d.done > live.probes) live.probes = d.done;
      const hit = /injectable|combinable|confirmed/.test(d.result || '');
      line(con, '', d.stage || t('tag_probe'),
        `${d.done}/${d.total || '?'}  ${d.url}  ${d.param || ''}`, tResult(d.result), pinned, hit);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'finding') {
      addFinding(d.finding, d.seq, live, true);
      markStats(() => drawStats(live));
    } else if (ev.kind === 'state') {
      setState(ev.text);
      if (ev.text !== 'running') {
        es.close(); state.es = null; settleConsole(ev.text);
        // only at the end does the engine total up the full coverage picture (which cap truncated how much), so fetch the record once more to draw it.
        // A past scan that was already finished when it was opened does not need another fetch: the detail carries it anyway, and it would send one more whole copy of every finding for nothing.
        if (!live.scan || live.scan.state === 'running') {
          api('/api/scans/' + scanId).then((s) => {
            if (stale()) return;
            live.scan = s;
            try { renderCover(live); } catch (e) { console.error(e); }
          }).catch(() => { /* if it cannot be fetched, keep the in-progress notice */ });
        }
      }
    }
  };
  es.onerror = () => { es.close(); state.es = null; };

  function showWaiting() {
    const box = $('#lvFindings');
    if (box && !box.children.length) {
      box.innerHTML = `<div class="waiting" id="lvWait">
        <span class="spin"></span>${esc(t('waiting'))}</div>`;
    }
  }
  // settleConsole handles "the scan has finished but the console is empty".
  //
  // Progress events are not written to disk, so the console holds nothing when paging back
  // through past scans. Leaving a tall box there looks like a broken UI; saying plainly why it is
  // empty beats leaving it empty. It also swaps the waiting placeholder for "no findings".
  function settleConsole(st) {
    if (st === 'running') return;
    if (!con.querySelector('.ln')) {
      con.classList.add('settled');
      con.innerHTML = `<div class="muted" style="padding:20px;text-align:center">${t('no_console')}</div>`;
    }
    // this function gets called twice: once when the detail endpoint decides "finished", and again on the SSE state event.
    // So it has to be re-entrant -- writing textContent directly is enough, and it clears the spinner element along with it.
    const w = $('#lvWait');
    if (w) w.textContent = t('no_findings');
  }
  function setState(st) {
    $('#lvState').innerHTML = statePill(st);
    $('#lvStop').style.display = st === 'running' ? '' : 'none';
  }
  // the stats build their structure only the first time, and change the numbers one by one afterwards.
  //
  // It used to rebuild innerHTML once per frame, measured at 1.76 ms -- running every frame
  // during a scan, that eats a tenth of the whole frame budget for nothing, while usually only
  // one or two of the six numbers have changed.
  //
  // The cache hangs off live rather than a local let: function declarations are hoisted but let
  // is not, and drawStats is called before this very line -- that would throw "cannot access
  // before initialization".
  function drawStats(l) {
    const box = $('#lvStats');
    if (!box) return;
    const vals = [l.pages, l.probes, l.findings,
      l.counts.high + l.counts.crit, l.counts.med, l.counts.low];
    if (!l.cells || !box.children.length) {
      box.innerHTML =
        stat(t('st_pages'), 0) + stat(t('st_points'), 0) + stat(t('st_findings'), 0) +
        stat(t('st_high'), 0, 'high') + stat(t('st_med'), 0, 'med') + stat(t('st_low'), 0);
      l.cells = [...box.querySelectorAll('.v')];
    }
    for (let i = 0; i < l.cells.length; i++) {
      const v = String(vals[i] || 0);
      if (l.cells[i].textContent !== v) l.cells[i].textContent = v;
    }
    const c = $('#lvCount');
    const txt = l.findings ? t('count_n', l.findings) : '';
    if (c && c.textContent !== txt) c.textContent = txt;
  }
  // findings are batched into the same frame before being inserted too.
  //
  // Calling insertAdjacentHTML one at a time relays out the whole list, measured at 3.5 ms each
  // time; when findings arrive in batches (after probing a whole endpoint, say) that is dozens of
  // reflows in a row.
  function addFinding(f, seq, l, isNew) {
    if (!f || l.seen.has(seq)) return;
    l.seen.add(seq);
    l.findings++;
    const s = f.severity || 'low';
    if (s === 'critical') l.counts.crit++;
    else if (s === 'high') l.counts.high++;
    else if (s === 'medium') l.counts.med++;
    else l.counts.low++;
    pendFinding(findingHTML(f, seq));
    if (isNew) toast(t('found_toast', seq, t('sev_' + s), f.param || ''));
  }
}

const stat = (k, v, cls) =>
  `<div class="stat ${cls || ''}"><div class="k">${esc(k)}</div><div class="v">${v || 0}</div></div>`;

// ---------- the parameters this scan used / the coverage notice ----------

// optsChips lists the parameters this scan actually used below the title.
//
// The parameters are read once, at the moment Start is clicked, and cannot be changed afterwards;
// if the UI did not show them, the user would have no way to confirm "did the number I changed
// actually make it in". What the backend records is the value the engine actually adopted.
function optsChips(o) {
  if (!o) return '';
  const chip = (k, v) => `<span class="chip">${k ? `<i>${esc(k)}</i>` : ''}${esc(v)}</span>`;
  const fmt = (n) => Number(n).toLocaleString();
  const bits = [];
  if (o.depth > 0) bits.push(chip(t('f_depth'), o.depth));
  if (o.maxPages > 0) bits.push(chip(t('f_maxpages'), fmt(o.maxPages)));
  if (o.maxRequests > 0) bits.push(chip(t('f_maxreq'), fmt(o.maxRequests)));
  if (o.rate > 0) bits.push(chip(t('f_rate'), o.rate));
  if (o.concurrency > 0) bits.push(chip(t('f_conc'), o.concurrency));
  if (o.wildcard && o.pagesPerHost > 0) bits.push(chip(t('f_pph'), o.pagesPerHost));
  // only the five fixed caps that were changed are listed (the defaults take up no room); what is recorded is the value the user typed.
  CAP_KEYS.forEach((k) => {
    if (o[k] > 0 && o[k] !== DEFAULTS[k]) bits.push(chip(t(ADV_LABEL[k]), fmt(o[k])));
  });
  FLAG_KEYS.filter((k) => o[k]).forEach((k) => bits.push(chip('', t(FLAG_LABEL[k]))));
  return bits.join('');
}

// coverageOf takes out which caps truncated this scan, and returns null when none did.
//
// Three sources, in decreasing order of trust: the exact statistics the engine recorded after
// finishing; an old record (one run before these statistics existed) can only be inferred roughly
// from the page count and the request count; while it is running there is only the "cap reached"
// the engine reported live.
function coverageOf(s, caps) {
  const sm = s.summary;
  const o = s.opts || {};
  let c;
  if (sm && sm.coverage) {
    c = { ...sm.coverage };
  } else if (sm) {
    c = { inferred: true };
    if (o.maxPages > 0 && sm.pages >= o.maxPages) c.pages_capped = -1;
    if (o.maxRequests > 0 && sm.requests >= o.maxRequests) c.budget_exhausted = true;
  } else {
    c = { live: s.state === 'running' };
    if (caps.has('pages')) c.pages_capped = -1;
    if (caps.has('host')) c.host_pages_capped = -1;
    if (caps.has('budget')) c.budget_exhausted = true;
  }
  const any = c.pages_capped || c.depth_capped || c.host_pages_capped || c.hosts_dropped ||
    c.passive_dropped || c.scripts_over_quota || c.scripts_unread || c.budget_exhausted ||
    c.deep_over_quota || c.late_seeds_capped || c.well_known_dropped || c.sitemaps_unread ||
    c.query_probe_off_count || c.probes_inconclusive || c.aux_inconclusive || c.rate_limit_sustained;
  return any ? c : null;
}

// suggest returns the parameters to adjust. They are suggestions only: once they have been filled
// into the form, it is up to the user whether to click Start.
//
// When the page cap is reached, the request budget is one pool shared by probing and crawling:
// opening up the pages makes the crawl spend more budget, and if more than half of it has already
// been used it has to be raised along with them, otherwise the pages are opened up, the budget
// runs dry first, and the reconnaissance that comes afterwards is starved instead.
// The ceiling on suggested values. Clicking "raise as suggested and rescan" all the way through
// multiplies by 4 and by 3 every time, and a few rounds of that is hundreds of thousands of pages
// and millions of requests -- and the more pages and requests there are, the more memory one scan
// takes (this project has had an incident with a single process committing 48 GB). Once the
// ceiling is reached nothing larger is suggested; a user who really wants more types it into the
// form themselves.
const SUG_MAX = { maxPages: 50000, maxRequests: 300000, pagesPerHost: 2000, depth: 10, ...CAP_MAX };

function suggest(cov, o, sm) {
  const cur = (k) => (o[k] > 0 ? o[k] : DEFAULTS[k]);
  const nice = (n) => Number(Number(n).toPrecision(2));
  const s = {};
  let needBudget = false;
  // the page budget for the late archive seeds is a quarter of Max pages, so raising Max pages widens it along with them.
  if (cov.pages_capped || cov.late_seeds_capped) {
    s.maxPages = nice(cur('maxPages') * 4);
    if (sm && sm.requests > cur('maxRequests') * 0.5) needBudget = true;
  }
  if (cov.depth_capped) s.depth = cur('depth') + 2;
  if (cov.host_pages_capped) s.pagesPerHost = nice(cur('pagesPerHost') * 4);
  if (cov.budget_exhausted || cov.passive_dropped || cov.scripts_over_quota ||
      cov.deep_over_quota || needBudget) {
    s.maxRequests = nice(cur('maxRequests') * 3);
  }
  // the adjustable fixed caps: the cap-reached breakdown the engine recorded (cap_advice) carries
  // "how large it would have to be to adopt everything", so suggest that number directly.
  // Where the request budget / the pages hold it down, take "the largest value that takes effect
  // under the current settings" -- typing a larger number would not make any more of it take
  // effect, and the panel text then says separately that the budget or the pages have to be
  // raised at the same time. An old record has no breakdown, so these few are not suggested and
  // the text only points the way.
  const adv = (cov && cov.cap_advice) || {};
  if (adv.deep) {
    // need_global is only there (the engine works it out) when "the global quota got in the way"
    // or when "raising the per-host share would eat up the global slots": in the latter case it
    // has to be suggested together with the per-host share, otherwise raising the per-host share
    // on its own squeezes out the hosts further down the queue.
    if (adv.deep.need_global > 0) {
      s.deepFetches = Math.min(adv.deep.need_global, adv.deep.max_effective_global || adv.deep.need_global);
    }
    if (adv.deep.over_host > 0 && adv.deep.need_host > 0) s.deepPerHost = adv.deep.need_host;
  }
  if (adv.sitemap && adv.sitemap.need > 0) {
    s.sitemapEntries = Math.min(adv.sitemap.need, adv.sitemap.max_effective || adv.sitemap.need);
  }
  if (adv.host_entries) {
    const h = adv.host_entries;
    // where half of "Pages per host" holds it down, take "the largest value that takes effect under the current settings": typing a larger one would not make any more of it take effect (the panel text says separately that Pages per host has to be raised at the same time).
    if (h.per_host_dropped > 0 && !h.per_host_bound_by_pages && h.need_per_host > 0) {
      s.hostEntries = Math.min(h.need_per_host, h.max_effective_per_host || h.need_per_host);
    }
    // need_total is the total requirement recomputed for "after each host is raised to the suggested value"; it is only suggested when the total is larger than it is now (raising the per-host cap makes it count when the total reaches its cap too).
    if (h.need_total > 0 && h.need_total > h.total) {
      s.hostEntriesTotal = Math.min(h.need_total, h.max_effective_total || h.need_total);
    }
  }
  // anything over the ceiling is pressed down to the ceiling; anything that is no longer larger than it is now is not suggested.
  for (const k of Object.keys(s)) {
    s[k] = Math.min(s[k], SUG_MAX[k]);
    if (s[k] <= cur(k)) delete s[k];
  }
  // when the target is rate limiting the suggestion runs the other way (lower the rate and the concurrency), so it must not go through the "raise only" filter above.
  Object.assign(s, rateLimitSuggest(cov, cur));
  return s;
}

// ---------- rate limit notice (RL1L) ----------
//
// When the target rate limits (HTTP 429, or a 503 carrying Retry-After), the scanner does not wait, retry or slow down, and the requests it sends are the same as before;
// the refused pages led to no links and no parameters, and the refused probe points are neither "no reflection" nor "protection holds" -- none of it may be read as "clean".
// The host name comes from the target site and is untrusted input; this only assembles text, and the caller passes it all through esc() when rendering.

const rlNum = (x) => { const n = Number(x); return Number.isFinite(n) && n > 0 ? n : 0; };

// rateLimitInfo takes the rate limit summary out of the coverage record; it returns null when there is no rate limiting worth mentioning (the occasional one is not recorded).
function rateLimitInfo(cov) {
  const inc = rlNum(cov.probes_inconclusive);
  const aux = rlNum(cov.aux_inconclusive);
  if (!(inc || aux || cov.rate_limit_sustained)) return null;
  const hosts = Array.isArray(cov.rate_limited_hosts) ? cov.rate_limited_hosts.filter((h) => h && typeof h === 'object') : [];
  const top = hosts[0];
  const cnt = top ? rlNum(top.count) : 0;
  const reqs = top ? rlNum(top.requests) : 0;
  let pct = '';
  if (cnt > 0 && reqs > 0) { const p = Math.floor(cnt * 100 / reqs); pct = p >= 1 ? p + '%' : '<1%'; }
  let wait = 0;
  for (const h of hosts) wait = Math.max(wait, rlNum(h.retry_after_s));
  return {
    n: rlNum(cov.rate_limited_requests),
    host: top && top.host != null ? String(top.host) : '',
    pct, inc, aux, pages: rlNum(cov.rate_limited_pages), passive: rlNum(cov.passive_rate_limited), wait,
  };
}

function rateLimitItem(cov) {
  const i = rateLimitInfo(cov);
  return i ? t('cv_rl', i.n, i.host, i.pct, i.inc, i.aux, i.pages, i.passive, i.wait) : '';
}

// rateLimitSuggest: lower requests per second to 3 and concurrency to 3; anything that is no longer larger than that is not suggested. Nothing is suggested at all when there is no rate limiting worth mentioning.
function rateLimitSuggest(cov, cur) {
  if (!rateLimitInfo(cov)) return {};
  const s = {};
  if (cur('rate') > 3) s.rate = 3;
  if (cur('concurrency') > 3) s.concurrency = 3;
  return s;
}

// ---------- crawl ledger (summary.diagnostics) ----------
//
// It answers "why was what I did not see not seen": whether the entry got into the site, why
// discovered URLs were not fetched, whether the crawl was healthy, and how much the browser
// render cost. It is a different matter from the coverage notice above -- counts like folds and
// off-site links are non-zero on almost every scan and are not "truncated by a cap", so this is
// its own block and it is shown even when no cap was reached at all.
// An old record does not have this item: it is treated throughout as absent and nothing is drawn.
//
// These few functions are all pure functions (they only return strings and never touch the DOM);
// the copy is assembled by t() and passed through esc() at the end, and the host names, URLs and
// error text that come from the site are all treated as untrusted input.

const DG_CLASSES = ['dns', 'refused', 'reset', 'timeout', 'tls', 'budget', 'skipped_scope', 'skipped_dangerous'];
const dgArr = (x) => (Array.isArray(x) ? x : []);
const dgNum = (x) => Number(x) || 0;
const dgStr = (x) => (x == null ? '' : String(x));
const dgClass = (c) => t('dg_c_' + (DG_CLASSES.includes(c) ? c : 'other'));

// dgNoUsable uses the same criterion as the Go side's Diagnostics.NoUsablePage: the crawl did
// produce results, but every response obtained was either a 3xx stub redirecting off-site or
// blocked (the rest being failures), and not one normal page. Here no page count and no endpoint
// count can show that the scan got into the site (an entry with a query string that 302s to
// single sign-on registers an endpoint too; and when a batch of pages are all stubs for the same
// off-site host, the page count is more than 1 as well).
function dgNoUsable(d) {
  const f = d && d.fetch && typeof d.fetch === 'object' ? d.fetch : null;
  if (!f) return false;
  const st = dgArr(f.status).filter((x) => x && dgNum(x.count) > 0);
  if (st.some((x) => x.bucket !== '3xx_outscope' && x.bucket !== 'blocked')) return false;
  return st.length > 0 || dgNum(f.failures) > 0;
}

// dgStopped: returns an explanation when the scan was interrupted / truncated by the request budget (the ledger holds URLs still queued, or the budget is exhausted), and an empty string otherwise.
// Saying "API-only host / a larger depth will not help" at that point would be wrong (the same criterion as the Go side's Summary.stoppedCause).
function dgStopped(d, sm) {
  const c = d.crawl && typeof d.crawl === 'object' ? d.crawl : null;
  const parts = [];
  if (c && (dgNum(c.leftover_at_stop) > 0 || dgNum(c.leftover_seeds) > 0)) {
    parts.push(t('dg_entry_stopped', dgNum(c.leftover_at_stop)));
  }
  if (sm.coverage && typeof sm.coverage === 'object' && sm.coverage.budget_exhausted) parts.push(t('dg_entry_budget'));
  return parts.join(' ');
}

// diagEntry returns the whole explanation of "the scan could not get into the site", and an empty string when the entry was normal (or more than one page was fetched).
function diagEntry(d, sm) {
  const pages = dgNum(sm.pages);
  const pageOnly = pages <= 1 && dgNum(sm.endpoints) === 0;
  const unusable = dgNoUsable(d);
  if (!pageOnly && !unusable) return '';
  const entries = dgArr(d.entry).filter((e) => e && typeof e === 'object');
  if (pages === 0) {
    // only say "no request was sent" when every entry was blocked at the door; when an entry really did send a request, look at the main reason the fetch failed.
    const isSkip = (e) => e.error_class === 'skipped_scope' || e.error_class === 'skipped_dangerous';
    const skipped = entries.find(isSkip);
    if (skipped && !entries.some((e) => !isSkip(e))) return t('dg_zero') + ' ' + dgClass(skipped.error_class);
    const top = d.fetch && dgArr(d.fetch.errors)[0];
    if (top) return t('dg_zero_why', dgClass(top.class), dgNum(top.count), dgStr(top.example));
    return t('dg_zero');
  }
  const off = entries.find((e) => e.redirect_host);
  if (!pageOnly) {
    // pages were fetched (endpoints were even registered), but not one normal page.
    const stopped = dgStopped(d, sm);
    return t('dg_unusable', pages) + (off ? ' ' + t('dg_unusable_host', dgNum(off.status), dgStr(off.redirect_host), dgStr(off.url)) : '') +
      (stopped ? ' ' + stopped : '');
  }
  if (off) return t('dg_entry_redirect', dgNum(off.status), dgStr(off.redirect_host), dgStr(off.url));
  const auth = entries.find((e) => (dgNum(e.status) === 401 || dgNum(e.status) === 403) && !e.blocked);
  if (auth) return t('dg_entry_auth', dgNum(auth.status), dgStr(auth.url));
  const bad = entries.find((e) => dgNum(e.status) >= 400 && !e.blocked);
  if (bad) return t('dg_entry_status', dgNum(bad.status), dgStr(bad.url));
  const jump = entries.find((e) => dgNum(e.status) >= 300 && dgNum(e.status) < 400);
  if (jump) return t('dg_entry_3xx', dgNum(jump.status), dgStr(jump.url));
  // a scan that was interrupted / truncated by the budget is not an "API-only host" (the same order as the Go side: look at the entry's own landing first, then at this).
  const stopped = dgStopped(d, sm);
  if (stopped) return stopped;
  return t('dg_entry_only');
}

// diagLines breaks the ledger into the few explanation lines on the UI, and is an empty array when there is nothing to say.
function diagLines(d, sm) {
  const out = [];
  const fmt = (n) => Number(n).toLocaleString();
  const c = d.crawl && typeof d.crawl === 'object' ? d.crawl : null;
  const f = d.fetch && typeof d.fetch === 'object' ? d.fetch : null;
  const r = d.render && typeof d.render === 'object' ? d.render : null;

  // crawl health: only said when there were failures, or when only the entry page was fetched (saying it once on every normal scan would be nothing but noise).
  if (f && (dgNum(f.failures) > 0 || dgNum(sm.pages) <= 1 || dgNoUsable(d))) {
    const errs = dgArr(f.errors).map((e) => `${dgClass(e && e.class)} ${fmt(dgNum(e && e.count))}`).join(', ');
    out.push(t('dg_fetch', fmt(dgNum(f.attempts)), fmt(dgNum(f.failures)), errs));
    const st = dgArr(f.status).map((x) => `${dgStr(x && x.bucket)} ${fmt(dgNum(x && x.count))}`).join(', ');
    if (st) out.push(t('dg_status', st));
  }
  if (c) {
    if (dgNum(c.sig_folded) > 0) {
      const tops = dgArr(c.top_folds).slice(0, 3).map((x) =>
        `${dgStr(x && x.shape)} ×${fmt(dgNum(x && x.count))} (${dgStr(x && x.example)})`).join('; ');
      out.push(t('dg_fold', fmt(dgNum(c.sig_folded)), fmt(dgNum(c.sig_families)), tops, fmt(dgNum(c.fold_overflow))));
    }
    if (dgNum(c.out_of_scope) > 0) {
      const hosts = dgArr(c.top_hosts).slice(0, 5).map((h) => `${dgStr(h && h.host)} (${fmt(dgNum(h && h.count))})`).join(', ');
      out.push(t('dg_oos', fmt(dgNum(c.out_of_scope)), hosts));
      const sib = dgArr(c.sibling_hosts).slice(0, 5).map((h) => `${dgStr(h && h.host)} (${fmt(dgNum(h && h.count))})`).join(', ');
      if (sib) out.push(t('dg_sib', sib));
    }
    if (dgNum(c.excluded) > 0) out.push(t('dg_excl', fmt(dgNum(c.excluded))));
    if (dgNum(c.dangerous) > 0) {
      const ex = dgArr(c.danger_samples).slice(0, 3).map((x) => `${dgStr(x && x.url)} [${dgStr(x && x.keyword)}]`).join('; ');
      out.push(t('dg_danger', fmt(dgNum(c.dangerous)), ex));
    }
    if (dgNum(c.leftover_at_stop) > 0 || dgNum(c.leftover_seeds) > 0) {
      out.push(t('dg_left', fmt(dgNum(c.leftover_at_stop)), fmt(dgNum(c.leftover_seeds))));
    }
  }
  if (r) {
    if (dgNum(r.pages_rendered) > 0) {
      out.push(t('dg_render', fmt(dgNum(r.pages_rendered)), fmt(dgNum(r.render_failed)),
        fmt(dgNum(r.render_timeouts)), fmt(dgNum(r.browser_requests_seen))));
    }
    if (dgNum(r.offsite_stub_renders) > 0) out.push(t('dg_stub', fmt(dgNum(r.offsite_stub_renders))));
  }
  return out;
}

// diagHtml draws the crawl ledger: when the entry did not get into the site it is a conspicuous notice that is always expanded, and the rest is folded into one small expandable block.
function diagHtml(sm) {
  const d = sm && sm.diagnostics;
  if (!d || typeof d !== 'object') return '';
  const head = diagEntry(d, sm);
  const lines = diagLines(d, sm);
  if (!head && !lines.length) return '';
  return `<div class="diagbox">
    ${head ? `<div class="dg-warn"><b>${esc(t('dg_entry_t'))}</b><div>${esc(head)}</div></div>` : ''}
    ${lines.length ? `<details class="dg"${head ? ' open' : ''}><summary>${esc(t('dg_title'))}</summary>
      <ul>${lines.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>` : ''}
  </div>`;
}

function renderCover(live) {
  const box = $('#lvCover');
  const s = live.scan;
  if (!box || !s) return;
  const cov = coverageOf(s, live.caps);
  // the ledger and the coverage notice do not depend on each other: "why the URLs were not fetched" has to be visible even when no cap was reached at all.
  const diag = diagHtml(s.summary);
  if (!cov) { box.innerHTML = diag; return; }

  const o = s.opts || {};
  const sm = s.summary || null;
  const fmt = (n) => Number(n).toLocaleString();
  const cur = (k) => (o[k] > 0 ? o[k] : DEFAULTS[k]);
  const items = [];
  if (cov.pages_capped) {
    let x = t('cv_pages', fmt(cur('maxPages')), cov.pages_capped);
    // say outright how much budget is left, so the user knows whether to adjust the pages or the budget.
    if (sm && o.maxRequests > 0 && sm.requests < o.maxRequests * 0.9) {
      x += ' ' + t('cv_pages_room', fmt(sm.requests), fmt(o.maxRequests));
    }
    items.push(x);
  }
  if (cov.depth_capped) items.push(t('cv_depth', cur('depth'), cov.depth_capped));
  if (cov.host_pages_capped) {
    const names = (cov.host_caps || []).filter((h) => h && h.host).slice(0, 3).map((h) => h.host).join(', ');
    items.push(t('cv_host', cur('pagesPerHost'), cov.host_pages_capped, names));
  }
  if (cov.hosts_dropped) {
    // which hosts exactly were not scanned: list the first few, so the user can scan them separately as specific subdomains.
    const dn = (cov.hosts_dropped_names || []).filter((h) => typeof h === 'string' && h);
    const shown = dn.slice(0, 10).join(', ') + (cov.hosts_dropped > 10 && dn.length ? ' …' : '');
    items.push(t('cv_hosts', cov.hosts_dropped, shown));
  }
  if (cov.budget_exhausted) items.push(t('cv_budget', fmt(cur('maxRequests'))));
  if (cov.passive_dropped) items.push(t('cv_passive', cov.passive_dropped));
  if (cov.scripts_over_quota) items.push(t('cv_scripts', cov.scripts_over_quota));
  if (cov.deep_over_quota) {
    // name which option to adjust and how large it is suggested to be (cap_advice); an old record has no breakdown, so it only points the way to the advanced parameters.
    const d = cov.cap_advice && cov.cap_advice.deep;
    items.push(t('cv_deep', cov.deep_over_quota) + ' ' + (d ? t('cv_deep_adv', d) : t('cv_cap_old')));
  }
  if (cov.late_seeds_capped) items.push(t('cv_late', cov.late_seeds_capped));
  // the two halves are said separately: when only one half is non-zero, do not print the other half as "0".
  if (cov.well_known_dropped) {
    const a = cov.cap_advice || {};
    const extra = [];
    if (a.sitemap) extra.push(t('cv_wk_adv', a.sitemap));
    if (a.host_entries) extra.push(t('cv_wkh_adv', a.host_entries));
    items.push(t('cv_wk', cov.well_known_dropped) + ' ' + (extra.length ? extra.join(' ') : t('cv_cap_old')));
  }
  if (cov.sitemaps_unread) items.push(t('cv_wk_unread', cov.sitemaps_unread));
  if (cov.scripts_unread) items.push(t('cv_unread', cov.scripts_unread));
  const rlItem = rateLimitItem(cov);
  if (rlItem) items.push(rlItem);
  if (cov.query_probe_off_count) {
    // the DOM query string probe switched off per host: list the first few host names, and give only the total for the rest.
    const qn = (cov.query_probe_off_hosts || []).filter((h) => typeof h === 'string' && h);
    const qshown = qn.slice(0, 10).join(', ') + (cov.query_probe_off_count > 10 && qn.length ? ' …' : '');
    items.push(t('cv_qp_off', cov.query_probe_off_count, qshown));
  }

  const sug = suggest(cov, o, sm);
  // the deep-mining global quota defaults to "auto", and the engine records the value currently in effect in the breakdown; when there is none, write "auto".
  const curShown = (k) => {
    if (k === 'deepFetches' && !(o[k] > 0)) {
      const lim = cov.cap_advice && cov.cap_advice.deep && cov.cap_advice.deep.limit;
      return lim > 0 ? fmt(lim) : t('f_auto');
    }
    return fmt(cur(k));
  };
  const sugKeys = ADV_KEYS.filter((k) => sug[k] !== undefined);
  const capped = cov.pages_capped || cov.depth_capped || cov.host_pages_capped || cov.hosts_dropped ||
    cov.budget_exhausted || cov.passive_dropped || cov.scripts_over_quota || cov.deep_over_quota ||
    cov.late_seeds_capped || cov.well_known_dropped || cov.sitemaps_unread || cov.query_probe_off_count;
  const running = !!cov.live;
  // when the suggestions hold nothing but "lower the rate / lower the concurrency" (the reverse-direction suggestion for rate limiting), the cost is put differently: the lower it goes the slower it is, but the fewer requests are refused.
  const onlyLowering = !!rateLimitInfo(cov) && sugKeys.length > 0 && sugKeys.every((k) => k === 'rate' || k === 'concurrency');
  // when there is only rate limiting, and not one probe is inconclusive because of it, nothing was lost: use a neutral title and subtitle, and do not claim "some content could not be fetched".
  const rl = rateLimitInfo(cov);
  const rlOnly = !!rl && !capped && !running && !rl.inc && !rl.aux && !cov.scripts_unread && !cov.scripts_over_quota;
  const title = rlOnly ? t('cv_title_rl') : t(!capped ? 'cv_title_unread' : running ? 'cv_title_live' : 'cv_title');
  const subtitle = rlOnly ? t('cv_sub_rl', rl.pages) : t(running ? 'cv_sub_live' : 'cv_sub');

  box.innerHTML = `<div class="cover">
    <div class="ct">${esc(title)}</div>
    <div class="cs">${esc(subtitle)}</div>
    <ul>${items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    ${(cov.facet_skipped || cov.route_collapsed) ? `<div class="cs">${esc(t('cv_folds', cov.facet_skipped || 0, cov.route_collapsed || 0))}</div>` : ''}
    ${cov.inferred ? `<div class="cs">${esc(t('cv_inferred'))}</div>` : ''}
    ${sugKeys.length ? `<div class="sug">
      <span>${esc(t('cv_sug'))}${sugKeys.map((k) =>
        `<b>${esc(t(ADV_LABEL[k]))}</b> ${esc(curShown(k))} → <b>${esc(fmt(sug[k]))}</b>`).join('; ')}</span>
      <span class="muted">${esc(t(onlyLowering ? 'cv_sug_cost_rl' : 'cv_sug_cost'))}</span>
      <button class="btn" id="cvGo">${esc(t(running ? 'cv_btn_live' : 'cv_btn'))}</button>
    </div>` : ''}
  </div>${diag}`;
  const b = $('#cvGo');
  if (b) b.addEventListener('click', () => rerunWith(s, sug));
}

// rerunWith fills the previous configuration, together with the suggested values, into the
// new-scan form, and only starts once the user has confirmed it.
//
// It does not start the scan by itself: raising the limits means longer, more memory and more
// requests landing on the target, and that decision has to be made by a person.
function rerunWith(s, sug) {
  const o = s.opts || {};
  draft.target = s.target;
  draft.cookie = o.cookie || '';
  draft.cookieFor = draft.cookie ? String(s.target).trim() : '';
  draft.flags = {};
  FLAG_KEYS.forEach((k) => { if (o[k]) draft.flags[k] = true; });
  draft.adv = {};
  ADV_KEYS.forEach((k) => {
    const v = sug[k] !== undefined ? sug[k] : (o[k] > 0 ? o[k] : undefined);
    if (v !== undefined && v !== DEFAULTS[k]) draft.adv[k] = String(v);
  });
  draft.notice = true;
  go('new');
}

// ---------- console: batched writes, one batch per frame ----------
//
// A version that "inserts a line as each one arrives" was measured: 3.3 ms for a single line,
// 6.6 s for 2000 lines.
// The bottleneck is not creating the nodes, it is the `con.scrollTop = con.scrollHeight` at the
// end of every line -- reading scrollHeight forces the browser to reflow immediately. With
// several hundred events per second in one big scan, this one thing alone can fill up the main
// thread, and nothing on the page responds to a click.
//
// It was changed to accumulate the lines waiting to be written and insert them all at once on the
// next frame: the reflow goes from "once per line" to "once per frame".
const CONSOLE_MAX = 600;
let conBuf = [];
let conEl = null;
let framePending = false;
let statsDirty = null;
let fdBuf = [];

function line(con, cls, tag, text, right, pinned, hit) {
  conEl = con;
  conBuf.push({ cls, tag, text, right, hit, pinned });
  // the buffer itself has to be capped too. requestAnimationFrame does not fire when the tab is
  // switched to the background, yet the scan keeps pushing progress -- without a cap, a few dozen
  // minutes of that is hundreds of thousands of entries piled up in memory.
  // The lines beyond the cap get trimmed in the end anyway, so dropping them early is the same as
  // dropping them late.
  if (conBuf.length > CONSOLE_MAX * 2) conBuf = conBuf.slice(-CONSOLE_MAX);
  schedule();
}

// markStats notes that the stats need redrawing, batched to the next frame in the same way.
// Redrawing the stat cards once per progress event is another pointless reflow.
function markStats(fn) {
  statsDirty = fn;
  schedule();
}

function schedule() {
  if (framePending) return;
  framePending = true;
  // rAF takes care of the smoothness, the timer takes care of the fallback.
  //
  // Using rAF alone is wrong: when the window is covered or minimised, or when it sits in an
  // environment that does not paint, it may never fire -- and then the UI stays empty forever and
  // not one finding is seen. One run was measured where document.hidden was false yet rAF never
  // came, and all eighteen findings were stuck in the buffer.
  // The correctness of the rendering cannot be staked on the premise that "the browser is bound
  // to paint".
  let ran = false;
  const run = () => { if (ran) return; ran = true; flush(); };
  requestAnimationFrame(run);
  setTimeout(run, 120);
}

function flush() {
  framePending = false;

  if (conBuf.length && conEl) {
    const con = conEl;
    // the detail endpoint may decide "finished" first and collapse the console into a single
    // explanation, while SSE only replays the history afterwards.
    // The explanation then has to be withdrawn and the height pulled back in, otherwise
    // height:auto gets stretched to a few thousand pixels by a few hundred lines.
    if (con.classList.contains('settled')) {
      con.classList.remove('settled');
      con.innerHTML = '';
    }
    // the part beyond the cap does not even need DOM built for it. Paging back to progress from
    // long ago is pointless; the results that really have to be kept are in the findings list
    // below.
    if (conBuf.length > CONSOLE_MAX) conBuf = conBuf.slice(-CONSOLE_MAX);

    const frag = document.createDocumentFragment();
    let pinned = true;
    for (const b of conBuf) {
      pinned = b.pinned;
      const el = document.createElement('div');
      el.className = 'ln ' + b.cls;
      el.innerHTML = `<span class="tag">${esc(b.tag)}</span><span class="u">${esc(b.text)}</span>` +
        (b.right ? `<span class="r ${b.hit ? 'hit' : ''}">${esc(b.right)}</span>` : '');
      frag.appendChild(el);
    }
    conBuf = [];
    con.appendChild(frag);
    // trim once and scroll once, not once per line.
    let over = con.children.length - CONSOLE_MAX;
    while (over-- > 0) con.removeChild(con.firstChild);
    if (pinned) con.scrollTop = con.scrollHeight;
  }

  if (fdBuf.length) {
    const box = document.querySelector('#lvFindings');
    if (box) {
      const w = document.querySelector('#lvWait');
      if (w) w.remove();
      // the new ones go at the front, so the buffer has to be assembled in reverse and inserted at the very front as a whole.
      box.insertAdjacentHTML('afterbegin', fdBuf.reverse().join(''));
    }
    fdBuf = [];
  }

  if (statsDirty) { const fn = statsDirty; statsDirty = null; fn(); }
}

// pendFinding queues one card into this frame's pending-insert queue.
function pendFinding(html) {
  fdBuf.push(html);
  schedule();
}

// ---------- finding cards ----------
//
// While folded only the title row is built; the detail is built when it is expanded.
//
// A complete card has dozens of nodes (the key-value table, the payload list, the evidence, the
// remediation advice), so a few hundred findings mean tens of thousands of nodes resident in the
// DOM -- and the vast majority of them are never expanded at all. Once they are built lazily, the
// length of the list has almost no effect on how smooth the page feels.
const FINDINGS = new Map();

function findingHTML(f, seq) {
  const sev = f.severity || 'low';
  const id = 'fd' + seq;
  FINDINGS.set(id, f);
  const ctx = ctxName(f.context);
  return `
  <div class="finding ${sev}" data-fd="${id}">
    <div class="top">
      <span class="muted" style="width:26px">#${seq}</span>
      <span class="sev ${sev}">${esc(t('sev_' + sev))}</span>
      <span class="t">${esc(f.param || '')} <span class="muted">·</span> ${esc(shortUrl(f.url))}</span>
      <span class="meta">${esc(t('kind_' + f.kind) || f.kind || '')} · ${esc(ctx)}</span>
    </div>
    <div class="body"></div>
  </div>`;
}

const ctxName = (c) => CTX_NAMES.en[c] || c || '';
const locName = (l) => LOC_NAMES.en[l] || l || '';

// findingBody generates the detail. It is called once, on the first expansion, and reused afterwards.
function findingBody(f) {
  const ctx = ctxName(f.context);
  const row = (k, v) => v ? `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>` : '';
  const block = (title, val) => val ? `<div class="sect"><h4>${esc(title)}</h4>
      <div class="pay"><code>${esc(val)}</code>
      <button class="cp" data-cp="${esc(val)}">${esc(t('l_copy'))}</button></div></div>` : '';
  const payloads = (f.suggested_payloads || []).map((p) =>
    `<div class="pay"><code>${esc(p)}</code>
       <button class="cp" data-cp="${esc(p)}">${esc(t('l_copy'))}</button></div>`).join('');

  return `
    <dl class="kv">
      ${row(t('d_url'), f.url)}
      ${row(t('d_param'), `${f.param || ''} (${locName(f.location)})`)}
      ${row(t('d_context'), ctx)}
      ${row(t('d_kept'), f.kept_chars)}
      ${row(t('d_filtered'), f.filtered_chars)}
      ${f.dom_source ? row(t('d_flow'), `${f.dom_source} -> ${f.dom_sink || ''}`) : ''}
    </dl>
    ${payloads ? `<div class="sect"><h4>${esc(t('d_payloads'))}</h4>${payloads}</div>` : ''}
    ${block(t('d_probe'), f.probe_url)}
    ${block(t('d_curl'), f.curl)}
    ${f.evidence ? `<div class="sect"><h4>${esc(t('d_evidence'))}</h4>
      <div class="code">${esc(f.evidence)}</div></div>` : ''}
    ${f.remediation ? `<div class="note">${esc(f.remediation)}</div>` : ''}`;
}

// expanding and folding go through event delegation, which also takes care of building the detail lazily.
document.addEventListener('click', (e) => {
  const top = e.target.closest('.finding > .top');
  if (!top) return;
  const card = top.parentNode;
  const body = card.querySelector('.body');
  if (body && !body.innerHTML) {
    const f = FINDINGS.get(card.dataset.fd);
    if (f) body.innerHTML = findingBody(f);
  }
  card.classList.toggle('open');
});

function shortUrl(u) {
  try {
    const x = new URL(u);
    const s = x.host + x.pathname + (x.search || '');
    return s.length > 78 ? s.slice(0, 75) + '…' : s;
  } catch { return (u || '').slice(0, 78); }
}

document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-cp]');
  if (!b) return;
  e.stopPropagation();
  navigator.clipboard.writeText(b.dataset.cp).then(() => {
    const old = b.textContent;
    b.textContent = t('l_copied'); b.classList.add('ok');
    setTimeout(() => { b.textContent = old; b.classList.remove('ok'); }, 1400);
  }).catch(() => toast(t('copy_fail'), true));
});

// ---------- history ----------
async function viewHistory() {
  main.innerHTML = `<div class="head"><div><h1>${esc(t('h_title'))}</h1>
    <div class="sub">${esc(t('h_sub'))}</div></div></div><div id="hist"></div>`;
  try {
    const list = await api('/api/scans');
    if (!list.length) {
      $('#hist').innerHTML = emptyBox(t('h_empty_t'), t('h_empty_s'));
      return;
    }
    $('#hist').innerHTML = `<table><thead><tr>
      <th>${esc(t('h_target'))}</th><th style="width:104px">${esc(t('h_state'))}</th>
      <th style="width:116px">${esc(t('h_found'))}</th>
      <th style="width:150px">${esc(t('h_started'))}</th><th style="width:74px"></th>
    </tr></thead><tbody>${list.map((s) => `
      <tr class="click" data-id="${esc(s.id)}">
        <td style="font-family:var(--mono);font-size:12.5px;color:var(--fg)">${esc(s.target)}</td>
        <td>${statePill(s.state)}</td>
        <td>${sevBadges(s.severity)}</td>
        <td class="muted">${new Date(s.started).toLocaleString()}</td>
        <td><button class="cp" data-del="${esc(s.id)}">${esc(t('h_delete'))}</button></td>
      </tr>`).join('')}</tbody></table>`;
    document.querySelectorAll('tr.click').forEach((tr) =>
      tr.addEventListener('click', () => go('live', tr.dataset.id)));
    document.querySelectorAll('[data-del]').forEach((b) =>
      b.addEventListener('click', async (e) => {
        e.stopPropagation();
        if (!confirm(t('h_confirm'))) return;
        await api('/api/scans/' + b.dataset.del, { method: 'DELETE' });
        viewHistory();
      }));
  } catch (e) { toast(e.message, true); }
}

const emptyBox = (a, b) =>
  `<div class="empty"><div class="big">◌</div><div>${esc(a)}</div>
   <div class="muted" style="margin-top:6px">${esc(b)}</div></div>`;

// ---------- startup ----------
async function loadMeta() {
  try {
    state.meta = await api('/api/meta');
    $('#ver').textContent = 'v' + (state.meta.version || '');
    state.locked = null;
  } catch (e) {
    // there is almost only one reason for this: the URL carried no token. The UI shell is a static
    // file and does not go through the credential, so at that point the page opens but every
    // endpoint returns 401 -- it has to be said plainly, otherwise it is an empty shell where
    // clicking anything does nothing.
    state.locked = e.message;
  }
}

// viewLocked is the landing page for when the credential is wrong.
//
// This credential is not authorisation, it is cross-site defence: the service listens on the
// loopback address only, but any page in the browser on this machine can send a request to
// loopback. Without the credential, some website you happened to open could drive this scanner
// into scanning an arbitrary target, and do it from your own IP.
function viewLocked() {
  main.innerHTML = `
  <div class="head"><div><h1>${esc(t('lk_title'))}</h1>
    <div class="sub">${esc(t('lk_sub'))}</div></div></div>
  <div class="card"><div class="muted">${esc(t('lk_how'))}</div></div>`;
}

(function wireChrome() {
  document.querySelectorAll('nav button').forEach((b) =>
    b.addEventListener('click', () => go(b.dataset.v)));
})();

(async function init() {
  paintChrome();
  await loadMeta();
  try {
    const running = (await api('/api/scans')).find((s) => s.state === 'running');
    if (running) { go('live', running.id); return; }
  } catch { /* on first start there is no history; ignore it */ }
  render();
})();
