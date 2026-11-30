// UI copy.
//
// The Twitter audience is mostly overseas, so English was a first-class citizen here rather than
// a bolted-on translation -- both copies were written to the habits of their own language, with no
// word-for-word rendering of the other. The UI followed the browser language by default and
// remembered the choice once it had been switched by hand.
//
// The Chinese locale and the language switch have since been removed: the UI is English-only, and
// index.html declares the document language statically, so there is no detection and no remembered
// choice any more. The en: wrapper level is kept, because the test harnesses index into it.
const DICT = {
  en: {
    nav_new: 'New scan', nav_live: 'Live', nav_history: 'History',

    new_title: 'New scan',
    new_sub: 'Scans run on this machine. Traffic comes from your own IP.',
    new_target: 'Target',
    new_placeholder: 'example.com   https://example.com/path   *.example.com',
    new_start: 'Start scan', new_starting: 'Starting…',
    opt_wildcard: 'Expand subdomains', opt_nobrowser: 'No headless browser',
    opt_nopassive: 'Skip web archives', opt_nopath: 'Skip path segments',
    opt_nocombo: 'Skip multi-param combos', opt_sequential: 'Crawl first, then scan',
    opt_pdom: 'Scan DOM alongside crawl (early start)',
    opt_pdom_tip: 'Runs DOM checks on already-crawled pages while the crawl is still running so DOM results appear ' +
      'earlier; pages not tested in time are completed after the crawl. At default concurrency the head start is small ' +
      '(noticeable mainly on sites with many pages). It takes a share of the browser tabs, so the crawl may be a little slower; ' +
      'it lowers browser process priority on Windows and runs the early checks in a separate browser context. ' +
      'The aim is the same coverage as the default mode, but it is not guaranteed to be identical: pages whose behaviour depends on ' +
      'browser state (cookies, local storage) may produce extra or missing findings. Browser page loads usually rise by 0-3%. ' +
      'Ignored together with "Crawl first, then scan" or "No headless browser".',
    adv: 'Advanced',
    f_depth: 'Crawl depth', f_maxpages: 'Max pages', f_maxreq: 'Request budget',
    f_rate: 'Requests / sec', f_conc: 'Concurrency', f_cookie: 'Cookie (for authenticated scans)',
    f_pph: 'Pages per host', f_pph_hint: 'Wildcard scans only',
    adv_hint: 'These values are read once, when you press Start, and cannot be changed while the scan runs. ' +
      'Larger values cover more pages but take longer and use more memory.',
    adv_reset: 'Reset to defaults',
    bad_num: (f, isRate) => isRate
      ? `“${f}” must be a number greater than 0 (leave empty for the default)`
      : `“${f}” must be a whole number greater than 0 (leave empty for the default)`,
    bad_big: (f) => `“${f}” is too large`,
    cookie_cleared: 'Target changed — cookie cleared (a session only applies to the target it was entered for)',
    rerun_filled: 'Filled in from the previous scan plus the suggested values. Check them, then press Start.',

    cv_title: 'Coverage notice: this scan hit a limit',
    cv_title_live: 'The scan is still running, but it has hit a limit',
    cv_title_unread: 'Some content could not be fetched',
    cv_sub: '“No findings” only holds for what was actually scanned — it does not mean the whole site is clean.',
    cv_sub_live: 'Whatever hit a limit will not grow any further. To change a limit, stop and start a new scan (scans cannot be resumed).',
    cv_pages: (max, n) => `Max pages (${max}) reached: ` +
      (n > 0 ? `${Number(n).toLocaleString()} discovered URLs were not fetched` : 'newly discovered URLs will no longer be fetched') +
      '. Parameters on such URLs are still tested, but their links, forms and scripts are no longer followed.',
    cv_pages_room: (used, total) => `Only ${used} of ${total} requests were used — the page limit was the bottleneck, not the budget.`,
    cv_depth: (d, n) => `Crawl depth (${d}) reached: ${Number(n).toLocaleString()} URLs were not expanded.`,
    cv_host: (max, n, names) => `Pages per host (${max}) reached` +
      (n > 0 ? `: ${Number(n).toLocaleString()} URLs skipped${names ? `, mostly on ${names}` : ''}` : '') +
      '. This is separate from “Max pages” — raising “Max pages” does not help here.',
    cv_hosts: (n, names) => `${Number(n).toLocaleString()} scannable hosts were skipped entirely because of the host-count limit` + (names ? ` (${names})` : '') +
      '. It is not adjustable in the web UI yet; scan those subdomains individually instead.',
    cv_budget: (b) => `Request budget (${b}) exhausted: later parameter probing could not send requests, so “no reflection” in the progress log does not mean nothing reflects — that part was never scanned.`,
    cv_passive: (n) => `${Number(n).toLocaleString()} more archive endpoints were dropped by the quota and never registered as injection points — heavier than the items above. The quota scales with the request budget; raise it to relax this.`,
    cv_scripts: (n) => `${Number(n).toLocaleString()} in-site scripts were not read because of the script quota (endpoints often hide in scripts). Raising the request budget relaxes it.`,
    cv_deep: (n) => `About ${Number(n).toLocaleString()} lazy chunks or source maps were not fetched because of the deep-mining quota (routes and endpoints mostly live in chunks).`,
    cv_late: (n) => `${Number(n).toLocaleString()} archive seeds that arrived after the main crawl were not fetched because of their page budget (a quarter of Max pages); raising Max pages relaxes it. Their parameters are still tested.`,
    cv_wk: (n) => `About ${Number(n).toLocaleString()} robots.txt / sitemap entries were not adopted (chosen round-robin by shape).`,
    cv_wk_unread: (u) => `${Number(u).toLocaleString()} child sitemaps in a sitemap index were not read because of the read limit.`,
    cv_folds: (f, r) => `Also, to avoid spending pages on parameter permutations of one template, faceted navigation folded ${Number(f).toLocaleString()} URLs and value-routed pages folded ${Number(r).toLocaleString()}; their parameters are still tested.`,
    cv_unread: (n) => `${Number(n).toLocaleString()} in-site scripts still could not be read after retries (timeouts, blocks or size). This is unrelated to any limit; adjusting parameters will not help.`,
    cv_qp_off: (n, names) => `${Number(n).toLocaleString()} hosts blocked or rate-limited us repeatedly, so the DOM query-string probe was switched off for them and part of it was skipped` + (names ? ` (${names})` : '') +
      '. Fragment, window.name and other inputs that never reach the server are still tested on those hosts; only the "taint in the query string" round was not completed on some pages. Other hosts are unaffected. Lower the rate or add a session and rescan those hosts on their own.',
    cv_rl: (n, host, pct, inc, aux, pages, passive, wait) => `The target is rate limiting (HTTP 429): ${Number(n).toLocaleString()} requests were refused` +
      (host && pct ? ` (${pct} of the requests to ${host})` : '') +
      [inc ? `${Number(inc).toLocaleString()} probe points are inconclusive because of it (this is not "no reflection")` : '',
        aux ? `${Number(aux).toLocaleString()} auxiliary probes (param discovery / combo / stored / blind) were inconclusive too` : '',
        pages ? `${Number(pages).toLocaleString()} page fetches were refused, so they yielded no links or parameters but still used up page quota` : '',
        passive ? `archive queries were rate limited ${Number(passive).toLocaleString()} times` : ''].filter(Boolean).map((x) => '; ' + x).join('') +
      '. A rate-limited response carries none of the application\'s own output, so whatever was not fetched or judged was effectively not scanned and must not be read as clean. ' +
      (wait ? `The target asked for waits of up to ${Number(wait).toLocaleString()} s (the scanner did not wait). ` : '') +
      'For fuller coverage: lower requests/sec to 3 or less, lower concurrency to 2-4, or ask the owner to allow-list the scan source IP, then rescan.',
    cv_title_rl: 'The target is rate limiting (HTTP 429)',
    cv_sub_rl: (pages) => 'No probe point was left inconclusive. ' + (pages ? 'Refused page fetches returned no real content, so their links and parameters were not discovered. ' : '') +
      '“No findings” only holds for what was actually fetched.',
    cv_inferred: 'This scan ran before coverage tracking existed; the above is inferred from page and request counts.',

    dg_title: 'Crawl ledger: where discovered URLs went',
    dg_entry_t: 'The scan never got inside the site — “no findings” means nothing here',
    dg_entry_redirect: (st, host, url) => `The entry answered ${st} → ${host} (out of scope), so the scan did not enter the site; it only saw a redirect stub and scanned none of the site's pages. ` +
      `If ${host} is within your authorisation, scan it as its own target (the web UI has no extra-scope option); for single sign-on you also need a session cookie. (Entry: ${url})`,
    dg_entry_status: (st, url) => `The entry returned HTTP ${st} with nothing to crawl, so the scan only saw this one error page. Check the entry URL, or start from a page that opens normally. (Entry: ${url})`,
    dg_entry_3xx: (st, url) => `The entry returned a ${st} redirect that was not followed, so the scan only saw the redirect stub. Check the entry URL, or start from the redirect target. (Entry: ${url})`,
    dg_entry_auth: (st, url) => `The entry returned HTTP ${st} (access denied) with nothing to crawl, so the scan only saw this one page. Usual causes: login required — supply a valid session cookie; or bot protection / a WAF blocked the source — lower the rate or use an allowed source IP; or the entry URL is wrong. (Entry: ${url})`,
    dg_entry_stopped: (n) => `The scan was stopped right after the entry page with ${n} discovered URLs still queued and never fetched, so the result only covers the entry page. This does not mean the site is fine — let the scan run to the end.`,
    dg_entry_budget: 'The request budget ran out, so the scan was most likely cut short near the entry page and the result only covers that one page. This does not mean the site is fine — raise the request budget and rescan.',
    dg_unusable: (n) => `Of the ${n} pages fetched, none was a normal page of the site (all were redirects to an outside host, blocked, or failed), so the scan never got inside the site and scanned none of its pages. This does not mean the site is fine.`,
    dg_unusable_host: (st, host, url) => `The entry answered ${st} → ${host} (out of scope). If ${host} is within your authorisation, scan it as a separate target; for single sign-on, also supply a session cookie. (Entry: ${url})`,
    dg_entry_only: 'Only the entry page was fetched and it linked to no parameterised endpoint. It may be an API-only host (empty root), or the entry may be blocked; a larger depth will not help. “No findings” does not mean the site is clean.',
    dg_zero: 'Not a single page was fetched.',
    dg_zero_why: (cls, n, ex) => `Not a single page was fetched. Main cause: ${cls}, ${n} times` + (ex ? `; for example: ${ex}` : '') + '.',
    dg_c_dns: 'DNS lookup failed', dg_c_refused: 'connection refused', dg_c_reset: 'connection reset by peer',
    dg_c_timeout: 'connect / response timeout', dg_c_tls: 'TLS handshake failed', dg_c_budget: 'request budget exhausted',
    dg_c_skipped_scope: 'The entry URL is outside the scope, so no request was sent.',
    dg_c_skipped_dangerous: 'The entry URL contains a destructive-action keyword (logout, delete…) and is never visited under the read-only rule, so no request was sent.',
    dg_c_other: 'other network error',
    dg_fetch: (a, f, errs) => `${a} page fetches, ${f} of them got no response` + (errs ? `: ${errs}` : '') + '.',
    dg_status: (st) => `Fetches that did get a response, by status: ${st}.`,
    dg_fold: (n, fam, tops, ovf) => `Folded by template: ${n} URLs belong to endpoint shapes that already had 3 instances fetched (${fam} shapes) and were not fetched again; parameters on them are still tested.` +
      (ovf && ovf !== '0' ? ` The shape table is full: ${ovf} more folds could not be classified, so the shape count and the ranking are lower bounds.` : '') +
      (tops ? ` Largest: ${tops}` : ''),
    dg_oos: (n, hosts) => `The site links to ${n} URLs outside the authorised scope; none were visited. Top hosts: ${hosts}`,
    dg_sib: (hosts) => `Sibling hosts under the same domain as the target: ${hosts}. If they are also within your authorisation, scan them as separate targets or use a *.domain wildcard (a hint only — the scope is never widened automatically).`,
    dg_excl: (n) => `${n} URLs are on an in-scope host but were blocked by exclude / include rules and not visited.`,
    dg_danger: (n, ex) => `${n} URLs matched a destructive-action keyword (logout, delete…) and were not visited under the read-only rule` + (ex ? `, e.g. ${ex}` : '') + '.',
    dg_left: (n, seeds) => `When the scan was stopped, ${n} discovered URLs were still queued and never fetched` +
      (seeds !== '0' ? ` (plus ${seeds} late seeds not yet processed)` : '') + '.',
    dg_render: (n, f, to, br) => `The browser rendered ${n} pages (${f} failed, ${to} timed out); during rendering it sent ${br} requests of its own, which bypass the rate limit and are not counted against the request budget.`,
    dg_stub: (n) => `${n} redirects to an outside host were sent to the browser for rendering; the browser follows them off-site.`,
    cv_sug: 'Suggested: ',
    cv_sug_cost: 'Larger values take longer and use more memory.',
    cv_sug_cost_rl: 'Lower values make the scan slower, but fewer requests get refused.',
    cv_btn: 'Fill in suggested values and rescan', cv_btn_live: 'Fill in suggested values (does not stop this scan)',

    new_note: 'By default only a harmless probe is sent. One request reveals where a parameter ' +
      'is reflected and which special characters survive — enough to judge injectability and ' +
      'suggest payloads, <b>without sending them</b>. Firing the actual payload is left to you, ' +
      'so you never burn the target\'s WAF on a signature, or lose the chance to craft a bypass.',
    recent: 'Recent scans', see_all: 'View all →', no_findings: 'No findings',

    st_pages: 'Pages', st_points: 'Inj. points', st_findings: 'Findings',
    st_high: 'High', st_med: 'Medium', st_low: 'Low',
    stop: 'Stop', stop_asked: 'Stop requested',
    state_running: 'Running', state_done: 'Completed', state_stopped: 'Stopped', state_failed: 'Failed',
    findings: 'Findings', count_n: (n) => `${n} total`,
    waiting: 'Scanning — nothing found yet',
    no_console: 'Live progress is not kept for finished scans (a single scan emits tens of thousands of lines).<br>The full findings are below.',
    live_empty_t: 'No scan running', live_empty_s: 'Start one from “New scan”',

    h_title: 'History', h_sub: 'Everything is stored on this machine',
    h_target: 'Target', h_state: 'Status', h_found: 'Findings', h_started: 'Started',
    h_delete: 'Delete', h_confirm: 'Delete this scan?',
    h_empty_t: 'No scans yet', h_empty_s: 'Your first scan will show up here',

    l_copy: 'Copy', l_copied: 'Copied',

    lk_title: 'Open the address printed at startup',
    lk_sub: 'Not a licence — a local anti-CSRF credential',
    lk_how: 'Go back to the terminal where you started rscan and reopen the full address, the one carrying token=. The server only listens on loopback, but any page in your browser can reach loopback too: without this credential, any site you happen to visit could drive this scanner at targets of its choosing, from your own IP.',

    need_target: 'Enter a target',
    copy_fail: 'Copy failed — select the text manually',
    found_toast: (n, sev, param) => `Finding #${n}  ${sev}  ${param}`,

    sev_critical: 'Critical', sev_high: 'High', sev_medium: 'Medium', sev_low: 'Low', sev_info: 'Info',
    kind_reflected: 'Reflected', kind_dom: 'DOM', kind_stored: 'Stored', kind_blind: 'Blind',
    d_url: 'URL', d_param: 'Parameter', d_context: 'Context', d_kept: 'Chars kept',
    d_filtered: 'Filtered', d_flow: 'Data flow',
    d_payloads: 'Verify by hand (the scanner did not send these)',
    d_probe: 'Probe URL', d_curl: 'Reproduce', d_evidence: 'Evidence',
    tag_crawl: 'crawl', tag_probe: 'probe',

    // Adjustable fixed caps (advanced). Defaults are exactly as before; raising one only adds bounded requests and memory.
    cap_intro: 'The five fields below are fixed caps; the coverage notice names them when they bind. Leaving them empty or at the default behaves exactly as before; raising one only adds bounded requests and memory use.',
    f_auto: 'auto',
    f_deepf: 'Deep-mining quota · global', f_deepf_hint: 'Global number of lazy chunks / source maps fetched. Empty = automatic from the request budget (0.2%, 30–300). Each one is a request plus a script body in memory; max 5000, and never more than a tenth of the request budget.',
    f_deepp: 'Deep-mining quota · per host', f_deepp_hint: 'Per-host share of the deep-mining quota. Default 30, max 500. Still limited by the global quota; each one is a request plus memory.',
    f_smap: 'Site entries (robots/sitemap)', f_smap_hint: 'Entries adopted from the target site robots.txt / sitemap. Default 500, max 50,000. Each entry is a page queued on the first level and also costs page and request budget; never more than half of Max pages or a twentieth of the request budget.',
    f_hostn: 'Host entries · per host', f_hostn_hint: 'Wildcard scans only. Entries adopted per discovered host. Default 15, max 200; shares the host page quota and is capped at half of Pages per host.',
    f_hostt: 'Host entries · total', f_hostt_hint: 'Wildcard scans only. Entries adopted across all discovered hosts. Default 300, max 5,000; once raised, never more than a fiftieth of the request budget.',
    bad_cap: (f, max) => `“${f}” can be at most ${max}`,
    cv_cap_old: 'You can raise the matching cap under Advanced (deep-mining quota / site entries / host entries).',
    cv_deep_adv: (d) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (d.need_global > 0) {
        p.push(`global quota is ${n(d.limit)}: raise “${t('f_deepf')}” to ≥ ${n(d.need_global)}` +
          (!(d.over_global > 0) ? ` (raise it together with “${t('f_deepp')}”: raising only the per-host share eats the global quota and squeezes out later hosts)` : '') +
          (d.max_effective_global && d.need_global > d.max_effective_global
            ? ` (at most ${n(d.max_effective_global)} takes effect under this request budget; raise the budget too for more)` : ''));
      }
      if (d.over_host > 0) p.push(`per-host share is ${n(d.host_share)}: raise “${t('f_deepp')}” to ≥ ${n(d.need_host)}`);
      if (d.over_bytes > 0) p.push(`${n(d.over_bytes)} more were stopped by the cumulative size cap (${d.bytes_cap_mb} MB), a memory/traffic floor with no option`);
      return p.join('; ') + '. Each one is a request plus memory: larger is slower and heavier.';
    },
    cv_wk_adv: (s) => {
      const n = (x) => Number(x).toLocaleString();
      return `Target site: the adoption cap is ${n(s.cap)}; raise “${t('f_smap')}” to ≥ ${n(s.need)}` +
        (s.max_effective && s.need > s.max_effective
          ? ` (at most ${n(s.max_effective)} takes effect now, limited by ${s.bound_by === 'max_requests' ? 'a twentieth of the request budget' : 'half of Max pages'}; raise that too for more)` : '') + '.';
    },
    cv_wkh_adv: (h) => {
      const n = (x) => Number(x).toLocaleString();
      const p = [];
      if (h.per_host_dropped > 0) {
        p.push(h.per_host_bound_by_pages
          ? `per-host entries are held at ${n(h.per_host)} by half of Pages per host; raise Pages per host first`
          : `per-host cap is ${n(h.per_host)}: raise “${t('f_hostn')}” to ≥ ${n(h.need_per_host)}` +
            (h.max_effective_per_host && h.need_per_host > h.max_effective_per_host
              ? ` (limited by half of Pages per host: at most ${n(h.max_effective_per_host)} takes effect now; raise Pages per host too for more)` : ''));
      }
      if (h.need_total > 0) {
        p.push(`total cap is ${n(h.total)}: raise “${t('f_hostt')}” to ≥ ${n(h.need_total)}` +
          (h.max_effective_total && h.need_total > h.max_effective_total
            ? ` (at most ${n(h.max_effective_total)} takes effect under this request budget; raise the budget too for more)` : ''));
      }
      return 'Discovered hosts: ' + p.join('; ') + '.';
    },
  },
};

// The parameter location also comes from a backend enum value, so it too needs a label of its own
// here (this table was originally a zh/en pair; only the English half is left).
//
// It used to be printed verbatim, and the UI then showed self-contradictory wording such as
// "postMessage (fragment)" -- postMessage is not on the URL at all. The location verdict has since
// been fixed, and this table fills the labels in.
const LOC_NAMES = {
  en: {
    query: 'Query parameter', form: 'Form field', json: 'JSON field', multipart: 'Multipart field',
    header: 'Request header', cookie: 'Cookie', path: 'Path',
    fragment: 'URL fragment', browser: 'Browser-side source',
  },
};

// The context names are listed separately: they come from backend enum values and need a label of
// their own here (originally a zh/en pair; only the English half is left).
const CTX_NAMES = {
  en: {
    html_text: 'HTML text', html_comment: 'HTML comment', attr_double: 'Double-quoted attribute',
    attr_single: 'Single-quoted attribute', attr_unquoted: 'Unquoted attribute', attr_name: 'Attribute name',
    tag_name: 'Tag name', url_attr: 'URL attribute',
    script_string: 'JS string', script_template: 'Template literal',
    script_regex: 'Regex literal', script_block: 'Script block', script_comment: 'Script comment',
    script_data: 'Script data block (not executed)',
    event_handler: 'Event handler', rcdata: 'RCDATA', style_block: 'Style',
    unknown: 'Client-side render',
  },
};

function t(key, ...args) {
  const v = DICT.en[key];
  if (v === undefined) return key;
  return typeof v === 'function' ? v(...args) : v;
}

// tResult used to translate the progress phrases the backend pushed over. The backend sent those
// results in Chinese, the English UI mapped them by their original text, and anything it could not
// map was shown as it came -- letting one Chinese sentence show beat swallowing the result.
//
// The backend now emits English directly, so there is nothing left to map and the mapping table is
// gone. The function stays because app.js calls it on every progress note and result.
function tResult(s) {
  return s;
}
