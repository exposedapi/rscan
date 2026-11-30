/* r1scan 界面。原生 JS, 没有框架也没有构建步骤 ——
   二开版本最怕的就是"想改个文案还得先把前端工具链装起来"。

   数据来源两条:
     1. GET  /api/scans/<id>          一次取回全部状态 (快照)
     2. GET  /api/scans/<id>/stream   SSE 实时事件

   两者刻意并存: SSE 只保证"大体不丢", 落后太多的事件会被丢掉 (见服务端),
   所以每收到几条事件就用快照校正一次计数与资产列表。 */
(function () {
  'use strict';

  var TOKEN = new URLSearchParams(location.search).get('token') || '';
  var $ = function (id) { return document.getElementById(id); };

  var state = {
    id: null,
    stages: [],
    progress: {},
    current: '',
    subStage: '',
    subNote: '',
    stats: {},
    assets: {},
    findings: [],
    running: false,
    startedAt: 0,
    lastBeat: 0,
    seq: {}
  };

  // ---- 请求 ----
  function api(path, opt) {
    opt = opt || {};
    opt.headers = Object.assign({ 'X-R1-Token': TOKEN }, opt.headers || {});
    return fetch(path, opt).then(function (r) {
      if (!r.ok) {
        return r.json().catch(function () { return {}; }).then(function (e) {
          throw new Error(e.error || ('HTTP ' + r.status));
        });
      }
      return r.json();
    });
  }

  function toast(msg) {
    var t = document.createElement('div');
    t.className = 'toast';
    t.textContent = msg;
    document.body.appendChild(t);
    requestAnimationFrame(function () { t.classList.add('show'); });
    setTimeout(function () {
      t.classList.remove('show');
      setTimeout(function () { t.remove(); }, 250);
    }, 2600);
  }

  // ---- 表单 ----
  var fields = ['target', 'maxRequests', 'depth', 'maxPages', 'concurrency', 'rate',
    'cookie', 'domPageCap', 'endpointShare', 'dirDepth', 'expandShare', 'paramShare',
    'paramBatch', 'domShare', 'domMaxPages'];
  var checks = ['endpoints', 'extProbe', 'expand', 'params', 'deepDom', 'domNoBrowser',
    'noPassive', 'noBrowser'];

  function readForm(baseline) {
    var req = {};
    fields.forEach(function (id) {
      var el = $(id);
      if (!el) { return; }
      req[id] = el.type === 'number' ? Number(el.value) : el.value;
    });
    checks.forEach(function (id) {
      var el = $(id);
      if (!el) { return; }
      req[id] = el.checked || el.value === 'true';
    });
    // noBrowser 是 select, 值为字符串
    req.noBrowser = $('noBrowser').value === 'true';
    if (baseline) {
      // 对照扫描: 关掉全部增强层, 剩下的是纯 rscan 流程。
      ['endpoints', 'extProbe', 'expand', 'params', 'deepDom'].forEach(function (k) {
        req[k] = false;
      });
    }
    return req;
  }

  function setRunning(on) {
    state.running = on;
    $('run').disabled = on;
    $('baseline').disabled = on;
    $('stop').disabled = !on;
  }

  // ---- 流水线 ----
  function renderPipeline() {
    var box = $('pipeline');
    box.innerHTML = '';
    state.stages.forEach(function (st) {
      var el = document.createElement('div');
      var p = state.progress[st.id] || { done: 0, total: 0 };
      var active = st.id === state.current;
      el.className = 'stage' + (st.layer ? ' new' : '');
      if (active) { el.className += ' active'; }
      else if (p.doneAt) { el.className += ' done'; }
      el.title = st.note || '';

      // 没有总数可报的阶段 (抓取、DOM 检测) 画成来回移动的条。
      // 一条 width:0 的静态进度条看起来就是卡死, 而实际上它可能正在
      // 一个个页面地跑 —— 这里要让人一眼看出"在动"。
      var hasTotal = p.total > 0;
      var pct = hasTotal ? Math.min(100, Math.round(p.done * 100 / p.total)) : 0;
      var bar;
      if (active && !hasTotal) {
        bar = '<div class="bar"><i class="ind" style="width:40%"></i></div>';
      } else if (active) {
        bar = '<div class="bar"><i class="ind" style="width:' + Math.max(4, pct) + '%"></i></div>';
      } else {
        bar = '<div class="bar"><i style="width:' + pct + '%"></i></div>';
      }
      var num = hasTotal ? p.done + ' / ' + p.total + ' 额度' : (p.done ? String(p.done) : '—');
      el.innerHTML =
        '<div class="nm"><i class="dot"></i>' + esc(st.title) + '</div>' +
        '<div class="meta">' + num + '</div>' + bar;
      box.appendChild(el);
    });
  }

  // ---- 当前在做什么 ----
  function renderNow() {
    var bar = $('nowbar');
    var title = '';
    state.stages.forEach(function (s) { if (s.id === state.current) { title = s.title; } });
    var text = title || '等待开始';
    if (state.subStage) {
      // 主引擎内部那一块 (抓取 / 检测注入点 / DOM 检测) 往往占掉大半时间,
      // 把它顶到最前面显示, 否则使用者只会看到"主引擎"三个字一直不动。
      text = title + ' · ' + state.subStage;
    }
    $('now').textContent = state.running ? text : (state.rawState ? text : '等待开始');
    $('nownote').textContent = state.subNote || '';
    $('spin').className = 'spin' + (state.running ? '' : ' hidden');
    bar.style.display = 'flex';
    renderBeat();
  }

  function renderBeat() {
    var el = $('beat');
    if (!state.startedAt) { el.textContent = ''; return; }
    var now = Date.now();
    var total = Math.round((now - state.startedAt) / 1000);
    var idle = state.lastBeat ? Math.round((now - state.lastBeat) / 1000) : 0;
    var txt = '已用时 ' + fmtDur(total);
    if (state.running) {
      txt += ' · 最近一次活动 ' + (idle < 3 ? '刚刚' : fmtDur(idle) + ' 前');
    }
    el.textContent = txt;
    // 长时间没有任何事件: 明说"在读秒", 而不是让人猜是不是死了。
    el.className = 'beat' + (state.running && idle > 120 ? ' stale' : '');
  }

  function fmtDur(s) {
    if (s < 60) { return s + ' 秒'; }
    if (s < 3600) { return Math.floor(s / 60) + ' 分 ' + (s % 60) + ' 秒'; }
    return Math.floor(s / 3600) + ' 时 ' + Math.floor((s % 3600) / 60) + ' 分';
  }

  setInterval(renderBeat, 1000);

  // ---- 计数 ----
  function renderStats() {
    var s = state.stats || {};
    $('s-req').textContent = s.requests || 0;
    $('s-pages').textContent = s.pages || 0;
    $('s-ins').textContent = s.injectionPoints || 0;
    $('s-asset').textContent = assetCount();
    $('s-find').textContent = (state.findings || []).length;
    $('n-assets').textContent = assetCount();
    $('n-findings').textContent = (state.findings || []).length;
  }

  function assetCount() {
    var a = state.assets || {};
    return (a.endpoints || []).length + (a.hashRoutes || []).length +
      (a.apis || []).length + (a.params || []).length + (a.domLeads || []).length;
  }

  function renderState() {
    var el = $('state');
    var map = { running: '扫描中', done: '已完成', failed: '失败', stopped: '已停止' };
    var cls = state.rawState || '';
    el.className = 'state ' + cls;
    el.textContent = map[cls] || '待开始';
  }

  // ---- 资产 ----
  function renderAssets() {
    var a = state.assets || {};
    var s = state.stats || {};
    var g = $('gain');
    g.innerHTML = [
      card(s.discovered || 0, '端点命中', true),
      card(s.soft404 || 0, '软 404 滤掉'),
      card(s.newUrls || 0, '扩张新地址'),
      card((a.hashRoutes || []).length + (a.apis || []).length, '路由 / 接口'),
      card(s.confirmedParams || 0, '确认可用参数', true),
      card(s.domLeads || 0, 'DOM 静态线索'),
      card(s.domExecuted || 0, 'DOM 实际执行', true),
      card(s.extraRequests || 0, '增强层请求数')
    ].join('');

    var box = $('asset-blocks');
    var html = '';

    html += block('端点发现命中', (a.endpoints || []).length,
      '词表爆破 + 软 404 标定之后剩下的 —— 这些地址页面上一个链接都没有',
      (a.endpoints || []).map(function (e) {
        return '<div class="row"><span class="tag ' + esc(e.kind) + '">' + esc(e.kind) + '</span>' +
          '<span class="tag">' + e.status + '</span>' +
          '<span class="u">' + esc(e.url) + '</span>' +
          '<span class="tag">' + esc(e.title || e.note || '') + '</span></div>';
      }).join(''));

    html += block('从命中页面挖出的新地址', (a.outlinks || []).length,
      '目录列表、调试页、错误页里的链接, 零额外请求',
      (a.outlinks || []).map(function (u) {
        return '<div class="row"><span class="u">' + esc(u) + '</span></div>';
      }).join(''));

    html += block('确认可用的隐藏参数', (a.params || []).length,
      '取值被原样回显 = 确认存在; 响应变了但没回显 = 服务端读取了它',
      (a.params || []).map(function (p) {
        var refl = (p.reflected || []).map(function (n) { return '<span class="tag page">' + esc(n) + '</span>'; }).join(' ');
        var chg = (p.changed || []).map(function (n) { return '<span class="tag">' + esc(n) + '</span>'; }).join(' ');
        return '<div class="row"><span class="u">' + esc(p.endpoint) + '</span>' + refl + ' ' + chg + '</div>';
      }).join(''));

    html += block('前端路由 (hash)', (a.hashRoutes || []).length,
      '服务端看不到 # 后面的东西, 但这在浏览器里是一条完整的路由',
      (a.hashRoutes || []).map(function (u) {
        return '<div class="row"><span class="u">' + esc(u) + '</span></div>';
      }).join(''));

    html += block('接口地址', (a.apis || []).length,
      '脚本里的 /api/... 常量, 页面上没有链接指向它们',
      (a.apis || []).map(function (u) {
        return '<div class="row"><span class="u">' + esc(u) + '</span></div>';
      }).join(''));

    html += block('翻页', (a.pages || []).length,
      '按钮式翻页, 地址里原本没有分页参数',
      (a.pages || []).map(function (u) {
        return '<div class="row"><span class="u">' + esc(u) + '</span></div>';
      }).join(''));

    html += block('DOM 静态数据流线索', (a.domLeads || []).length,
      '代码里 输入源 -> 危险接收点 的赋值链。未在浏览器中验证, 是给人接着看的线索',
      (a.domLeads || []).map(function (l) {
        return '<div class="row"><span class="tag">' + esc(l.source) + '</span>' +
          '<span class="u">' + esc(l.page) + '</span>' +
          '<span class="tag">' + esc(l.sink) + '</span></div>';
      }).join(''));

    var techs = Object.keys(a.techs || {});
    if (techs.length) {
      html += block('技术指纹', techs.length, '认出门后面的产品, 决定优先试哪些专属路径',
        techs.map(function (h) {
          return '<div class="row"><span class="u">' + esc(h) + '</span>' +
            '<span class="tag">' + esc(a.techs[h]) + '</span></div>';
        }).join(''));
    }

    box.innerHTML = html;
  }

  function card(n, label, hi) {
    return '<div class="gcard' + (hi ? ' hi' : '') + '"><b>' + n + '</b><span>' + esc(label) + '</span></div>';
  }

  function block(title, n, note, rows) {
    var body = rows || '';
    if (!body) {
      body = '<div class="empty">这一项还没有内容。</div>';
    }
    return '<div class="block"><h3>' + esc(title) + ' <em>' + n + ' 条</em>' +
      (note ? '<em>· ' + esc(note) + '</em>' : '') + '</h3>' +
      '<div class="rows">' + body + '</div></div>';
  }

  // ---- 漏洞 ----
  function renderFindings() {
    var box = $('findings');
    var list = state.findings || [];
    if (!list.length) {
      box.innerHTML = '<div class="empty">还没有发现。扫描进行中时这里会实时增加。</div>';
      return;
    }
    box.innerHTML = list.map(function (f) {
      var kind = { reflected: '反射型', stored: '存储型', dom: 'DOM 型' }[f.kind] || f.kind;
      return '<div class="finding ' + esc(f.severity) + '">' +
        '<div class="hd">' +
        '<span class="badge ' + esc(f.severity) + '">' + esc(sevLabel(f.severity)) + '</span>' +
        '<span class="badge">' + esc(kind) + '</span>' +
        '<span class="badge ' + esc(f.confidence) + '">' + esc(confLabel(f.confidence)) + '</span>' +
        (f.param ? '<span class="badge">参数 ' + esc(f.param) + '</span>' : '') +
        (f.dom_sink ? '<span class="badge">接收点 ' + esc(f.dom_sink) + '</span>' : '') +
        '</div>' +
        '<div class="u">' + esc(f.method + ' ' + f.url) + '</div>' +
        (f.evidence ? '<div class="ev">' + esc(f.evidence) + '</div>' : '') +
        (f.remediation ? '<div class="rm">' + esc(f.remediation) + '</div>' : '') +
        (f.curl ? '<details class="curl"><summary>复现命令</summary><div class="ev">' + esc(f.curl) + '</div></details>' : '') +
        '</div>';
    }).join('');
  }

  function sevLabel(s) {
    return { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' }[s] || s;
  }
  function confLabel(c) {
    return {
      confirmed: '已确认执行', probable: '很可能', injectable: '可注入 (未打载荷)', possible: '可疑'
    }[c] || c;
  }

  // ---- 日志 ----
  var logCount = 0;
  function pushLog(text, cls) {
    var box = $('console');
    var d = document.createElement('div');
    d.className = 'ln' + (cls ? ' ' + cls : '');
    var t = new Date();
    d.innerHTML = '<span class="t">' +
      String(t.getHours()).padStart(2, '0') + ':' +
      String(t.getMinutes()).padStart(2, '0') + ':' +
      String(t.getSeconds()).padStart(2, '0') + '</span>' + esc(text);
    box.appendChild(d);
    // 日志只留最近 1500 行: 长扫描能刷出几万行, 全留着会把页面拖垮。
    if (++logCount > 1500) { box.removeChild(box.firstChild); logCount--; }
    box.parentElement.scrollTop = box.parentElement.scrollHeight;
  }

  function esc(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  // ---- 快照 / 事件 ----
  function applySnapshot(snap) {
    state.rawState = snap.state;
    state.stages = snap.stages || [];
    state.progress = snap.progress || {};
    state.current = snap.currentStage || '';
    state.subStage = snap.subStage || '';
    state.subNote = snap.subNote || '';
    state.stats = snap.stats || {};
    state.assets = snap.assets || {};
    state.findings = snap.findings || [];
    if (snap.started) { state.startedAt = Date.parse(snap.started) || state.startedAt; }
    if (snap.lastEvent) { state.lastBeat = Date.parse(snap.lastEvent) || state.lastBeat; }
    renderPipeline();
    renderStats();
    renderState();
    renderNow();
    renderAssets();
    renderFindings();
  }

  function applyEvent(ev) {
    var d = ev.data || {};
    state.lastBeat = Date.parse(ev.at) || Date.now();
    switch (ev.kind) {
      case 'stage':
        state.current = d.id;
        state.subStage = '';
        state.subNote = '';
        renderPipeline();
        renderNow();
        pushLog('▶ ' + (d.title || d.id), 'new');
        break;
      case 'substage':
        state.subStage = d.text || '';
        state.subNote = d.note || '';
        renderNow();
        pushLog('· ' + state.subStage, '');
        break;
      case 'progress':
        state.progress[d.id] = Object.assign({}, state.progress[d.id], { done: d.done, total: d.total });
        renderPipeline();
        break;
      case 'log':
        pushLog(ev.text, /警告|注意|失败|错误/.test(ev.text) ? 'warn' : '');
        break;
      case 'finding':
        if (d.finding) {
          state.findings.push(d.finding);
          renderStats();
          renderFindings();
          pushLog('发现 ' + sevLabel(d.finding.severity) + ': ' + d.finding.url, 'good');
        }
        break;
      case 'crawl':
        state.stats.pages = Math.max(state.stats.pages || 0, d.done || 0);
        if ((d.done || 0) % 25 === 0 || d.note) {
          pushLog('抓取 ' + d.done + ' · ' + d.url + ' · ' + (d.note || ''), '');
        }
        renderStats();
        renderNow();
        break;
      case 'probe':
        if (d.result && /发现/.test(d.result)) {
          pushLog('侦察 ' + d.url + ' · ' + d.param + ' · ' + d.result, 'good');
        }
        renderNow();
        break;
      case 'state':
        state.rawState = ev.text;
        renderState();
        renderNow();
        setRunning(ev.text === 'running');
        break;
    }
  }

  function watch(id) {
    state.id = id;
    var es = new EventSource('/api/scans/' + id + '/stream?token=' + encodeURIComponent(TOKEN));
    es.onmessage = function (e) {
      var ev;
      try { ev = JSON.parse(e.data); } catch (err) { return; }
      // 事件序号用来去重 (重连时服务端会把历史事件重发一遍)。
      var key = ev.kind + ':' + ev.seq;
      if (state.seq[ev.kind] !== undefined && ev.seq <= state.seq[ev.kind]) { return; }
      state.seq[ev.kind] = ev.seq;
      applyEvent(ev);
    };
    es.onerror = function () {
      // 扫描结束时服务端会正常收线, 这时不该反复重连。
      if (!state.running) { es.close(); }
    };
    return es;
  }

  // 定期用快照校正: SSE 落后太多时会丢事件, 计数与资产列表以快照为准。
  setInterval(function () {
    if (!state.id || !state.running) { return; }
    api('/api/scans/' + state.id).then(applySnapshot).catch(function () {});
  }, 5000);

  // ---- 交互 ----
  function start(baseline) {
    $('console').innerHTML = '';
    logCount = 0;
    state.findings = [];
    state.progress = {};
    state.current = '';
    state.subStage = '';
    state.subNote = '';
    state.seq = {};
    state.startedAt = Date.now();
    state.lastBeat = Date.now();
    var req = readForm(baseline);
    if (!req.target) { toast('请先填写扫描目标'); return; }
    setRunning(true);
    state.rawState = 'running';
    renderState();
    renderNow();
    pushLog(baseline ? '开始对照扫描 (纯 rscan 流程, 增强层全关)' : '开始扫描 (全部增强层已开启)', 'new');
    api('/api/scans', { method: 'POST', body: JSON.stringify(req) })
      .then(function (r) {
        watch(r.id);
        api('/api/scans/' + r.id).then(applySnapshot).catch(function () {});
      })
      .catch(function (e) {
        setRunning(false);
        state.rawState = 'failed';
        renderState();
        renderNow();
        toast(e.message);
        pushLog('启动失败: ' + e.message, 'err');
      });
  }

  $('run').onclick = function () { start(false); };
  $('baseline').onclick = function () { start(true); };
  $('stop').onclick = function () {
    if (!state.id) { return; }
    api('/api/scans/' + state.id + '/stop', { method: 'POST' })
      .then(function () { toast('已请求停止'); })
      .catch(function (e) { toast(e.message); });
  };

  $('export-assets').onclick = function () {
    if (!state.id) { toast('还没有扫描结果'); return; }
    location.href = '/api/scans/' + state.id + '/assets.json?token=' + encodeURIComponent(TOKEN);
  };
  $('export-all').onclick = function () {
    if (!state.id) { toast('还没有扫描结果'); return; }
    location.href = '/api/scans/' + state.id + '/report.json?token=' + encodeURIComponent(TOKEN);
  };

  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (t) {
    t.onclick = function () {
      Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (x) {
        x.classList.toggle('active', x === t);
      });
      Array.prototype.forEach.call(document.querySelectorAll('.pane'), function (p) {
        p.classList.toggle('active', p.id === 'pane-' + t.dataset.tab);
      });
    };
  });

  // 关掉某一层时把它的参数块变灰, 一眼能看出这一轮没跑它。
  ['endpoints', 'expand', 'params', 'deepDom'].forEach(function (id) {
    var el = $(id);
    if (!el) { return; }
    var sync = function () {
      var box = el.closest('.layer');
      if (box) { box.classList.toggle('off', !el.checked); }
    };
    el.addEventListener('change', sync);
    sync();
  });

  // 回车即开扫。
  $('target').addEventListener('keydown', function (e) {
    if (e.key === 'Enter') { start(false); }
  });

  // 载入流水线的固定顺序 (从 /api/meta 取, 与后端只定义一次)。
  api('/api/meta').then(function (m) {
    state.stages = m.layers || [];
    renderPipeline();
    document.title = 'r1scan v' + m.version + ' · 增强版 XSS 扫描器';
  }).catch(function (e) {
    pushLog('无法读取界面元信息: ' + e.message, 'err');
  });
})();
