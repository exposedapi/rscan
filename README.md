# rscan

XSS scanner, covering Reflected and DOM types.

This scanner has earned its author tens of thousands of dollars in XSS bounties on Microsoft's bug bounty programme (MSRC) and on YesWeHack.

![Some of the MSRC bounty payment records](docs/bounty-msrc.png)

![XSS reports submitted on YesWeHack](docs/bounty-ywh.png)

> **Summary** — rscan is an XSS scanner covering reflected and DOM-based
> vulnerabilities. It has earned its author tens of thousands of dollars in XSS
> bounties, on Microsoft's MSRC program and on YesWeHack.
>
> Unlike most scanners it sends **no attack payloads by
> default**: one harmless probe per parameter reveals both the HTML syntax context
> the value lands in and which special characters survive filtering — enough to
> answer "is this injectable?" without tripping a WAF and burning the source IP.
> The report gives you the context, the surviving characters and suggested
> payloads; actually sending them is left to you, because bypasses are
> context-specific and a human beats brute-forcing variants. Pass `--confirm` to
> have it send payloads and confirm execution in a headless browser.
>
> It also covers the half that decides a scanner's ceiling — finding the inputs:
> subdomains from certificate transparency and passive DNS, endpoints and
> real parameter names from web archives (Wayback, Common Crawl, OTX, URLScan)
> without touching the target, runtime network capture in a headless browser,
> and endpoints mined out of bundled JavaScript. `rscan serve` opens a local
> web UI for running scans and reading results.

---

## It sends no attack payloads by default

What most scanners do is fire payloads like `alert(1)`, `<script>` and `onerror=` at
every parameter in turn and see which one goes through. The problem is that these requests
have far too obvious a signature: a protected site blocks them immediately, and may even
tighten the policy for the whole source IP, after which even ordinary reconnaissance
becomes impossible, and the chance to craft a bypass by hand is lost along with it.

rscan sends only a harmless probe by default. The probe is made of random letters plus a
set of special characters, contains none of the keywords `alert`, `script` or `onerror`,
and one request answers two things at once:

- which syntactic position in the HTML the parameter is reflected in (text node, attribute value, JS string, comment...)
- the fate of each individual special character (kept verbatim, entity-encoded, or simply deleted)

With those two, "can this be injected?" already has an answer; there is no need to fire a
payload to prove it. The report gives the context, the chars kept, and a few payloads
suggested for that context, **but the scanner does not send them**. The last step is left
to a human, because bypasses depend heavily on the specific situation and a human is far
more efficient than brute-forcing variants.

When you want execution verified automatically, adding `--confirm` makes it go on to send
payloads after the reconnaissance and confirm them in a headless browser. That mode suits
your own test environment.

---

## XSS types covered

| Type | Description |
| --- | --- |
| Reflected | query parameters, form fields, JSON fields, cookies, request headers |
| DOM | runtime taint tracking, 6 classes of input source × 24 sinks |
| Client-side template injection | `{{}}` expression evaluation in AngularJS and Vue |

**Input sources** are not just the URL. Besides the fragment (three readings: the whole
fragment, `#?a=b`, `#a=b`) and the query string, `window.name`, `document.referrer`,
`postMessage`, `localStorage` and `document.cookie` are covered too. None of these is in
the URL; they have to be set up before the page scripts run, otherwise the page reads an
empty value and those data flows can never be tested.

**Sinks** covered:

```
innerHTML  outerHTML  shadowRoot.innerHTML  insertAdjacentHTML  setHTML
document.write  document.writeln  DOMParser.parseFromString
Range.createContextualFragment  iframe.srcdoc
eval  Function  setTimeout  setInterval
setAttribute (on* / href / src / srcdoc / action / formaction)
a.href  script.src  iframe.src  img.src  form.action  object.data
location.href  location.assign  location.replace  window.open
jQuery: html append prepend before after replaceWith wrap parseHTML globalEval
```

Each sink gets a payload of the matching form: innerHTML takes an HTML fragment, eval and
Function take JS code, `a.href` and `location` take a URL and only a pseudo-protocol works
there. Firing one single payload at every sink hits nothing.

The practice target carries 17 DOM cases, each one matching a real-world coding pattern,
and `TestDOMCoverage` requires every one of them to be detected -- that is the only way to
say anything definite about "whether coverage is complete". It currently stands at 17/17,
16 of them with execution confirmed in the browser.

**URL-class sinks have one more criterion.** `a.href`, `img.src` and `location.href`
receive a URL, and the `javascript:` pseudo-protocol only takes effect if it fills the
whole URL. Landing in the middle of `/page?x=<taint>` makes it just a piece of text.

The cost of not doing this was measured: many sites splice the current page URL back into
some link (a language switcher, a share button, canonical), so adding any parameter at all
to the address makes it show up in some `a.href`. One site reported more than two hundred
"any parameter flows into a.href" items because of it, all of them noise.

The criterion is: report it when the taint occupies the start of the value, otherwise only
report it once execution is actually confirmed. The probe position alone is not enough to
go on -- a batch probe puts many taints into the fragment, and at the "whole fragment"
position the taint is naturally not at the start, yet the real payload
`#javascript:alert(1)` is at the start, so going by position alone kills real
vulnerabilities.

**At most four items are reported per data flow.** When a site's pages come out of one
template, the same data flow repeats on dozens of pages. A few instances of each are enough
to locate it; the rest are folded into one statistics line.

**Cross-frame execution is caught too.** When a payload executes inside `srcdoc` or a
dynamic iframe, it calls that frame's own `alert`, which the parent page's hook cannot see.
There are two remedies: when the hook records an event it also writes a copy to the
top-level window, plus listening for browser-level native dialog events as a fallback.

---

## Asset collection: from one domain to injection points

How many vulnerabilities a scanner can report is capped not by its verdict logic but by
**how many entry points it actually saw**. If a parameter is never discovered, no amount of
accurate context analysis later has anywhere to be applied. So when all you give it is a
bare domain, the real work is in the first half:

```
one domain / wildcard
   │
   ├─ 1. subdomain discovery   certificate transparency, passive DNS (crt.sh, CertSpotter, HackerTarget)
   │
   ├─ 2. host filtering        liveness probe · internal-address filter · merge duplicate sites by response fingerprint
   │
   ├─ 3. URL collection        web archives: Wayback, Common Crawl, OTX, URLScan (does not touch the target)
   │                           page rendering · runtime network capture · endpoints and parameters inside bundled scripts
   │                           robots / sitemap · forms and links · known entry points from technology fingerprints
   │
   ├─ 4. endpoint merging      dedupe by signature, allocate the budget sorted "with parameters first"
   │
   └─ 5. injection points      the same parameter on the same path is tested only once
```

Every step subtracts, not because "less is better" but because the budget is finite: throw
tens of thousands of archive URLs straight into the queue and the requests get eaten by
repeated combinations of the same parameters. Measured on a real domain, filtering 93
subdomains down to 24 hosts worth scanning took only 16 seconds; on another site, after
merging the archive URLs by endpoint signature, more than nine tenths of the 5199
"injection points" were duplicates.

Two of these routes deserve a separate mention, because what they get cannot be had
anywhere else:

**Web archives never send a single request to the target**, so the target side notices
nothing at all, yet they turn up old interfaces that have been taken down but are in fact
still reachable on the server, plus the parameter names each URL really used -- and
parameter names are exactly what an active crawler finds hardest to collect in full.

**Runtime network capture** is the most reliable class of discovery: the page itself sends
out the real interfaces together with the real parameters verbatim, so you only have to
listen and record, and there is no question of guessing wrong.

This whole stage only reads public records and what the application exposes itself; it does
not guess and does not brute-force directories. When you want to try candidate parameter
names in bulk against known endpoints, turn it on explicitly with `--param-fuzz` -- it is
request-heavy and trips protection easily, so it is off by default.

The next two sections expand this chain: [Wildcard scanning](#wildcard-scanning) covers 1
and 2, [Reconnaissance](#reconnaissance) covers 3 and 4, together with how each trade-off
was arrived at the hard way.

---

## Wildcard scanning

The target can be given as a wildcard directly; the scanner finds the hosts under that
domain and then scans them one by one:

```bash
./rscan "*.example.com" --max-hosts 40 --pages-per-host 40
```

It goes in three steps, each of them subtracting:

**Collect them all.** Gather the subdomains from crt.sh, CertSpotter and HackerTarget.

**Probe for liveness.** Resolve and request each one. Drop those that do not resolve; drop
those that resolve to an internal address, since they cannot be reached from the public
side at all and a request would only time out all the way; those blocked by the WAF are
flagged too.

**Injection points are deduplicated by parameter.** The same parameter on the same path is
tested only once. The rule looks ordinary and matters enormously: an endpoint signature
contains all the parameter names, so `?a=1` and `?a=1&b=2` count as two endpoints and
parameter `a` gets tested twice. In archive data one path often has dozens of parameter
combinations; measured on one site, that blew up to 5199 injection points, more than nine
tenths of them repeats of the same set of parameters. Path normalisation was strengthened
too: hexadecimal strings of 8 characters or more, UUIDs and random token segments are all
merged -- one image service uses 25-character uppercase hexadecimal IDs, and without
normalisation every image would count as its own endpoint.

**Merge.** Hosts whose content is identical are merged into one by response fingerprint.
Dozens of subdomains sharing one parking page, or all redirecting to www, is extremely
common, and scanning each of them is pure waste -- the same code sits behind them all. The
fingerprint takes the status code, the title, the Server header and the size at
hundred-byte granularity, which leaves room for small differences such as a reflected
domain name or a timestamp.

Measured on a real domain:

| Stage | Count |
| --- | --- |
| subdomain discovery | 93 |
| duplicate content (merged) | 29 |
| unreachable | 27 |
| blocked by the WAF | 10 |
| resolved to an internal address | 3 |
| **worth scanning** | **24** |

93 down to 24, and the probing took only 16 seconds. Among those that came through were
pre-release environments such as `recette.esigate`, `qa.souscription` and
`rct-smartconnect`, whose protection is usually weaker than production's.

**Each host gets its own limit.** `--pages-per-host` is a necessity: dozens of hosts share
one global page budget, and any one content-heavy site among them can eat the whole budget,
leaving the remaining hosts without even a turn at their home page.

Add `--allow-private` when scanning inside a corporate network, otherwise hosts that
resolve to an internal address are treated as unreachable and skipped.

---

## Reconnaissance

A scanner's ceiling is decided by how many entry points it can discover. Given only a bare
domain, it has to mine out the paths and the parameters by itself. rscan uses five
independent routes that cover for each other:

**Web archives.** Before the scan starts, query Wayback Machine, Common Crawl, AlienVault
OTX and URLScan.io for the archived URLs of this domain. Not a single request goes to the
target, so the target side notices nothing at all.

The value lies in two places: archives often hold old interfaces that have been taken down
but are in fact still reachable on the server; and every historical URL carries the
parameter names that were really used, and parameter names are exactly what an active
crawler finds hardest to collect in full. Measured on a finance site, 27218 URLs came back,
among them authentication parameters such as `sessionDataKey`, `commonAuthCallerPath`,
`relyingParty` and `tenantDomain`, plus business parameters like `q6`, `x1` and `esl-k`
that no word list would ever contain.

Tens of thousands of URLs cannot go straight into the scan queue. After merging by endpoint
signature there are 7972 distinct endpoints, and sorting them "with parameters first" and
taking the top 9600 (the quota follows `--max-requests`) yields tens of thousands of
injection points. The sorting step matters a great deal: when the number of archived
entries exceeds the budget some of them must be dropped, and dropping by arrival order
amounts to a random sample, while endpoints with parameters are the places that can be
injected. Adding this rule multiplied the injection point count by 27.

But the sort cannot simply run all the way down and cut the top N. Counting across every
real-site report on hand, **10 of the 12 Reflected findings (83%) came from the "parameter
name unrecognisable" band** -- site-invented names like `centerLatitude`, `dtm_source`,
`idx` and `sm`. `q`, `search` and `page` are what developers see every day and guard
against every day; it is the parameters nobody remembers that nobody encodes. The
consequence of a pure sort is that once the high-scoring endpoints exceed the quota, not
one from the low-scoring band gets in (measured on a large portal: 25927 endpoints, quota
914, zero slots for the low band). So the low band has a guaranteed 50% of the slots.

**Common Crawl is read straight from the index files, not through its query API.**
`index.commoncrawl.org` has been unavailable for a long time -- measured over two
consecutive days, three measurements, retried through a different local proxy, always a
connect timeout with zero bytes, while example.com came back instantly through the same
proxy: the broken thing is its own service. But the index data sits safely on the
`data.commoncrawl.org` CDN, reachable in seven hundred milliseconds.

The way the index is organised makes "fetch only the part you need" possible:
`cluster.idx` is a block index sorted by SURT key, and `cdx-000NN.gz` is three hundred
shards, each segment compressed independently and decompressible on its own. So the
approach is a Range binary search over `cluster.idx`, then Range requests for the few
segments belonging to the target domain -- only tens of MB to download instead of the full
114 MB index.

Measured comparison (the same large portal site):

| | Wayback | Common Crawl (index read directly) |
| --- | --- | --- |
| URLs | 52555 | **61345** |
| distinct endpoints | -- | **32520** |
| time taken | 2 min 12 s | **18 s** |
| share with parameters | low | **60%** |

The difference comes from the different nature of the two indexes: Wayback records "any
snapshot anyone ever saved", so millions of user blog posts flood the key space; Common
Crawl records "the pages actually crawled in this round", which is far denser and loses
none of the URLs carrying a query string.

Two parameters were only settled the hard way:

- **Fetch everything when everything can be fetched; do not sample.** Taking the first N
  blocks truncates by SURT alphabetical order (the same flaw Wayback's `limit=` had
  originally); after switching to uniform sampling, 8 blocks out of 158 is still a 5%
  sampling rate, which for any specific endpoint is still a lottery.
- **Take three crawls spread across the years, not the three most recent.** How much of
  one domain was crawled differs by an order of magnitude between crawls: measured on one
  portal, the 2024 crawl covered 158 blocks and by 2026 only 17 were left. And the
  interfaces in the older batches that have been taken down but are still reachable on the
  server are exactly the ones most likely to pay out.

**Query host by host, so no small host loses a single entry.** The archive index is sorted
by "hostname reversed + path", and the size of the range each host occupies differs by a
factor of thousands. Measured on a large portal (`*.example.com`), 40472 pages in all:

| Host | Pages |
| --- | --- |
| blog.example.com | 5563 |
| cafe.example.com | 2610 |
| search.example.com | 701 |
| admin.pay.example.com | 2 |
| sh.game / gf.game / isale.land | 1 each |

Querying the whole domain at once can only sample twenty-odd points, and the three largest
hosts take up 97% of the key space -- the sample points almost inevitably all land inside
the giant sites, and a small host has no chance of being picked at all. That is not bad
luck, it is structural. And the small hosts are exactly the valuable ones: admin back ends
and API sites like `admin.pay`, `api-guestbook` and `apis.fleamarket` have weaker
protection and are rarely scanned.

So after the domain-level query, each host is queried again on its own. Hosts with 32 pages
or fewer are fetched in their entirety, not one entry missed; larger ones are left to the
domain-level sample (their archives are mostly content pages, and their interface surface
is in fact not large). Measured across nine hosts in 76 seconds, eight were fetched in full
for 9019 entries in all, and among them was the endpoint of the Reflected vulnerability
this project reported earlier -- it hung on a campaign site with only one page in the
archives. It is a deterministic fetch now, no longer a matter of sampling luck.

Internal targets skip this step automatically. Those services would turn up nothing, while
the fact that "we are scanning this domain" would itself be leaked to a third party
instead.

**Certificate transparency and passive DNS.** `--passive-subdomains` additionally queries
crt.sh, CertSpotter and HackerTarget to mine out the target's subdomains. The subdomains
found have a second use: the step above queries the archives for each of them. Measured on
the same site, 182 subdomains came back, plenty of them pre-release and internal
environments such as `rct-`, `int-` and `www-pp` -- assets of that kind usually have weaker
protection. Discovered subdomains still have to pass the scope gate: being findable in an
archive does not mean you are authorised to scan it.

**Page rendering.** Every page is handed to a headless browser and really run, and links
are extracted from the rendered DOM. A modern front end turns the whole site into an empty
shell: the HTML the server returns holds nothing but a mount point and a bundle reference,
and a crawler that only parses the raw HTML finds not one link on such a site.

**Runtime network capture.** When the page runs, it sends out the real interfaces together
with the real parameters exactly as they are, and you only have to listen and record. This
is the most reliable class of discovery: the endpoint definitely exists, and the parameter
names and values are the ones the business already uses, so there is no question of
guessing wrong. Measured on a front-end-rendered site, this route raised the endpoint count
from 16 to 40.

**Endpoints and parameters inside scripts.** The application's own code states which
parameters each endpoint accepts, and all you have to do is read it. A piece of code from a
real case looks like this:

```js
"/in/imageReader.xhtml?id=" ... .concat(a ? "&ark=/ark:/".concat(a) : "")
```

The path and the parameter names are written in the same URL concatenation, 63 characters
apart. Associating them by proximity gives you that `/in/imageReader.xhtml` accepts the
three parameters `id`, `ark` and `highlight`. Of these, `ark` is in no link and in no form;
it exists only in this bundled code.

**robots.txt and sitemap.** A handful of requests in all, in exchange for a batch of paths
a crawl would not normally reach. The `Disallow` entries in robots are especially valuable:
the places a site goes out of its way to declare off limits to crawlers are often exactly
the back end, the export interfaces and the debug pages.

**Forms and links.** The most traditional route, but a form's `action` has to be added to
the crawl queue separately -- many search pages are only pointed at by a form, with no `a`
tag linking to them at all.

**Technology fingerprints and known entry points.** Some hosts have no crawlable content
whatsoever. The root path of an API gateway may return nothing but:

```json
{"fault":{"code":404,"type":"Status report","message":"Not Found"}}
```

Zero links, zero forms, zero scripts on the page, and all five routes above fail. But that
error structure is itself the evidence -- it is WSO2's standard output format. Once the
product is identified, you know which endpoints it exposes:
`/authenticationendpoint/error.do` accepts `status` and `statusMsg`, and the latter is
rendered straight into the HTML. Measured in practice, this route is the only source of
entry points for hosts of this kind.

There are three criteria for inclusion: the path is written in the product documentation or
in public material, it is reachable without authentication, and the parameter value reaches
the page. 14 products and 34 entry points are covered so far, which is an entirely
different thing from a directory word list of tens of thousands of entries -- only
**identified** products are probed, and each product has only a dozen or so entries.

All of these routes read what the application exposes itself, or read public records; they
do not guess. When you want to try candidate parameter names in bulk against known
endpoints, turn it on explicitly with `--param-fuzz`; it produces a good many requests and
trips protection easily, so it is off by default.

---

## Quick start

If you would rather not install Go, [Releases](https://github.com/r1s1226/rscan/releases)
has pre-built packages for every platform (Windows / Linux / macOS, x86-64 and arm64) that
run as soon as they are unpacked, with `SHA256SUMS.txt` alongside for verification.

If you do have Go:

```bash
go install github.com/r1s1226/rscan/cmd/rscan@latest
```

Or build from source:

```bash
go build -o rscan ./cmd/rscan
```

Chrome or Edge also has to be installed on the machine. It will still run without one, but
it degrades automatically: DOM detection is unavailable, confidence reaches probable at
most, and front-end-rendered sites cannot be crawled either. Point `--browser-path` at the
browser when it is installed somewhere unusual.

First verify the tool itself against the bundled practice target:

```bash
go build -o rscan-testapp ./cmd/rscan-testapp && ./rscan-testapp -addr 127.0.0.1:18080
```

In another terminal:

```bash
./rscan http://127.0.0.1:18080/ --rate 0 --html report.html
```

The practice target holds both real vulnerabilities and endpoints where the protection is
correct, and both sides have to be checked: every one of the former has to be found, and
not one of the latter reported.

Scan a real site:

```bash
./rscan https://target.example.com/ --html report.html --json report.json
```

Scan a system that requires a login:

```bash
./rscan https://app.example.com/ --cookie "session=abc123" -H "X-Tenant-Id: 88"
```

For scans inside a bug bounty program, see
[Using rscan in bug bounty programs](#using-rscan-in-bug-bounty-programs).

---

## Using rscan in bug bounty programs

This section is about YesWeHack, HackerOne and Intigriti. The three platforms do not set the
testing rules themselves: **each program does**, on its own program page. Two programs on the
same platform differ from each other more than the platforms do. Read the program page first and
turn each rule into a flag. Where the program page and this section disagree, the program page
wins.

### Before the first request

Check these on the program page. If one of them cannot be met, do not point the scanner at that
program.

1. **Is automated scanning allowed at all?** Some programs forbid scanners and automated tools
   outright. rscan is one.
2. **Is the host in scope?** Compare against the scope list, the out-of-scope list included. A
   wildcard scan is only correct when the program itself lists a wildcard such as
   `*.example.com`.
3. **Does XSS qualify?** Some programs exclude reflected XSS, or pay only against a demonstrated
   impact.
4. **Which identification is required?** A User-Agent, a custom header, or both.
5. **Which rate limit applies?** Per second or per minute.
6. **Are there further conditions?** A VPN or a fixed source IP, test accounts created through
   the platform's email alias, a cap on the number of accounts, hours during which testing is
   allowed.

### From a program rule to a flag

| Program rule | Flag | What to know |
| --- | --- | --- |
| Identifying User-Agent | `--user-agent "<value>"` | Sent on every request, the browser's included. Never replaced by a probe: a pinned header is not an injection point |
| Identifying header | `-H "<Name>: <value>"` | The same. Repeatable |
| Rate limit of N requests per second | `--rate <below N> --no-browser` | See "Rate limits" below |
| Rate limit per minute | `--rate <N/60, rounded down>` | Fractions work: 45 per minute is `--rate 0.7` |
| Only the listed hosts are in scope | `--include '^https://<host>/'` | **A target host always brings its own subdomains into scope** and no flag turns that off, so `app.example.com` also allows `beta.app.example.com`. Sibling hosts such as `api.example.com` are *not* included. To pin a scan to exactly one host, use `--include` |
| Only some paths are in scope | `--url-file` together with `--include '<regex>'` | There is no path allow-list; `--include` is the tool for it |
| Hosts or paths out of scope | `--exclude '<regex>'` | Repeatable |
| Nothing may be written | the default | Do not add `--test-post`, `--stored` or `--blind-url` |
| No attack payloads, or no "aggressive" testing | the default | Do not add `--confirm` or `--param-fuzz` |
| Do not disclose the target to third parties | `--no-passive`, **and no wildcard target** | `--no-passive` turns off the archive queries only (Wayback, Common Crawl, OTX, URLScan). It does **not** cover wildcard host discovery: a `*.example.com` target still hands the apex domain to all seven third parties -- those four plus crt.sh, CertSpotter and HackerTarget -- because that step is gated on the target being a wildcard and not on this flag. Where the target may not be disclosed, pass concrete hosts |
| Testing behind a login | `--cookie "<session>"` | Use an account you created for this program |
| A fixed source IP or a VPN | none | Connect the VPN on the machine before starting. There is no proxy flag: the HTTP client honours `HTTP_PROXY` and `HTTPS_PROXY`, but rscan passes no proxy setting to the headless browser, so pair a proxy with `--no-browser` |

How the identification usually looks, as examples only -- the exact name and value are on the
program page:

| Platform | Typical shape of the rule | Email alias for test accounts |
| --- | --- | --- |
| YesWeHack | A User-Agent or header carrying your YesWeHack username | `<username>@yeswehack.ninja` |
| HackerOne | A header such as `X-HackerOne-Research: <username>` | `<username>@wearehackerone.com` |
| Intigriti | A User-Agent or header carrying your Intigriti username | `<username>@intigriti.me` |

### Rate limits

Four properties of the limiter decide whether a program's limit is actually met.

- **`--rate` is one global limit**, not one per host. A wildcard scan across forty hosts shares
  it.
- **It allows a short burst.** The limiter is a token bucket whose burst equals the rate rounded
  down (at least 1), so a single second can carry more requests than the average. Set the value
  below the program's limit, not at it.
- **Requests the headless browser makes are not limited** and do not count against
  `--max-requests`: the browser is a separate process with its own network stack and never passes
  through the rate-limited HTTP client. Under a strict limit use `--no-browser`, which also turns
  off DOM detection and rendering.
- **The wildcard liveness probe is not limited either.** A `*.example.com` scan probes every
  subdomain it discovered through a client of its own, so those requests are outside `--rate` and
  outside `--max-requests` as well. Its concurrency is `-c` doubled, which is the only handle on
  it. It does send `--user-agent` and `-H`, so the identification a program requires is on those
  requests.
- **The scanner does not slow down on HTTP 429.** It counts the rate-limited responses and names
  them in the report, but keeps its pace. If the report shows 429s, stop and lower `--rate`.

### Three ways to run it

**A strict program.** A required User-Agent and header, a low rate limit, no third parties, no
browser:

```bash
./rscan https://app.example.com/ --user-agent "<required-ua>" -H "<Required-Header>: <value>" --rate 1.5 -c 2 --no-browser --no-passive --no-headers
```

**Path-based scope.** Only some paths of a host are in scope. Put the known in-scope URLs in a
file and hold the scan to that path:

```bash
./rscan --url-file inscope-urls.txt --include '^https://app\.example\.com/portal/' --user-agent "<required-ua>" --rate 1.5 -c 2 --no-browser --no-passive --no-headers
```

**A permissive program.** Wildcard scope, no strict rate limit, scanners allowed. The browser is
on, so DOM XSS is covered:

```bash
./rscan "*.example.com" --user-agent "<required-ua>" --rate 5 -c 5 --browser-tabs 5 --max-hosts 20 --pages-per-host 40 --no-headers
```

`--no-headers` is in all three on purpose. A value reflected out of `Referer`, `User-Agent` or
`X-Forwarded-For` is rarely exploitable, because an attacker cannot set those headers in a
victim's browser. Such a finding needs a second step -- a cache that stores the response, for
instance -- before it is worth a report.

### From a finding to a report

rscan's default output is a lead, not a report. The confidence "injectable (no payload sent)"
means the context and the surviving characters make an injection possible. It does not mean code
ran. All three platforms expect a proof of concept a triager can replay.

1. **Open the probe URL** from the report and look at the reflection in the page source.
2. **Build the payload by hand** from the suggested ones and the characters that survived. This is
   the step rscan leaves to you.
3. **Show execution in a current browser**, with a harmless payload such as
   `alert(document.domain)`, on your own account or session.
4. **Check that the origin matters.** XSS on a sandbox domain, or on a domain that holds no
   session, carries little impact.
5. **Read the program's exclusions again.** Self-XSS, XSS that needs an outdated browser, and XSS
   behind an unlikely interaction are all commonly excluded.

Findings that are not reportable as they stand:

| Finding | What is missing |
| --- | --- |
| "injectable", no payload sent | Execution in a browser |
| A DOM flow out of `localStorage` or `document.cookie` | A way for an attacker to write that value in the victim's browser |
| A DOM flow out of `postMessage`, confidence "possible" | A page on another origin that can send the message, and a check that the handler does not verify the origin |
| Prototype pollution | A gadget that turns the polluted property into script execution |
| A reflection in a request header | A way to set that header for a victim, cache poisoning for instance |
| Client-side template injection without execution | A working expression for the framework version in use |

Reaching for `--confirm` is the tool's shortcut for step 3. It sends attack payloads at the target
and exposes the scan to a WAF. Use it on a program only where the program allows automated
exploitation attempts; doing step 3 by hand on the single finding is the safer default.

---

## Web UI

Besides the command line there is a local graphical interface, good for watching a scan run
or for going back through the history later:

![rscan's local web UI: live counters, line-by-line progress, every finding listed as it arrives](docs/ui.png)

```bash
./rscan serve
```

It prints an address carrying a credential and opens it in the default browser
automatically:

```
rscan UI started

  http://127.0.0.1:7317/?token=ccc48ecde71da9487dc4425f739894e1

data directory: /home/you/.config/rscan
memory limit: 8 GiB (adjustable with --mem-limit)
Press Ctrl+C to finish.
```

Three pages:

| Page | Contents |
| --- | --- |
| New scan | target, seven switches, advanced parameters; the defaults are the same ones as on the command line |
| Running | live counters, line-by-line progress, a toast for every finding, can be stopped at any time |
| History | every scan record, stored on this machine, expandable to see the full evidence for each finding |

The interface follows the system light/dark setting and is English-only. The scan always
runs on this machine and the requests go out from your own IP -- bounty programmes often
require the scan source IP to be registered, which a hosted scanner cannot do.

**The `token=` string in the address has to be included.** It is not a licence, it is a
local anti-CSRF credential: the service only listens on loopback, but any page in the
browser on this machine can send requests to loopback -- without this credential, some
website you happen to open could drive this scanner at targets of its choosing in the
background, from your own IP. Typing `127.0.0.1:7317` by hand only shows an explanatory
page, because the page skeleton is a static file and needs no credential, while every API
does. The credential is new on every start.

To use it from another machine, wrap an SSH tunnel around it yourself; do not expose the
port directly: the scanner can send requests at any target, so exposing it amounts to
running an open proxy.

---

## How a scan runs

```
robots/sitemap           ┐
page rendering           ├→  entry discovery  →  harmless probe  →  context and character analysis  →  report
runtime network capture  │                                          ↓
script endpoint reading  │                                          (--confirm) payload verification + browser confirmation
forms and links          ┘
```

While it runs, the terminal shows the URL and the parameter being scanned, one line at a
time:

```
  [  17/  70] GET  target.example.com/in/imageReader.xhtml   id          no reflection
  [  18/  70] GET  target.example.com/in/imageReader.xhtml   ark         injectable (reflected at 3 sites)
  [  19/  70] GET  target.example.com/in/imageReader.xhtml   highlight   injectable (reflected at 1 sites)
```

Each result in the report looks like this:

```
parameter: ark (query)   context: JS string   confidence: injectable (no payload sent)
chars kept: <>"'`/(){};=:-+&$* ,
filtered:   \ -> (deleted)
verify by hand (the scanner did not send these):
  </script><svg onload=alert(1)>
  ";alert(1);//
  "-alert(1)-"
  "-import('data:application/javascript;base64,YWxlcnQoMSk=')-"
probe URL: https://target.example.com/in/imageReader.xhtml?ark=gu3s6la%3C...
```

---

## Instant reporting and live-write

An injection point is reported and written into a file the moment it is found, without
waiting for the scan to end. In the terminal it looks like this:

```
  >>> finding #1  [High / Reflected]
      GET https://target.com/search?q=hello
      parameter q   context JS string
      chars kept <>"'`/(){};=:-+&$* ,
      suggestion ";alert(1);//
```

Every parameter refreshes a line of progress during the scan, and the moment a result is
found it has to stand out from those lines, so an independent multi-line block is used
rather than one more progress line.

Two files are written at the same time, in the current directory by default, named after
the target and the time:

- `rscan-<target>-<time>.jsonl` for programs to read, one record per line
- `rscan-<target>-<time>.txt` for humans to read, each entry carrying the reproduction URL, the chars kept, the suggested payload and a curl command

**Why JSONL and not a JSON array.** A full scan easily takes tens of minutes, and if it is
Ctrl+C'd part way, banned by the target, or the machine has a problem, what has already
been found should not disappear with it. With JSONL every line written is one complete,
parseable record; a JSON array is only valid once the closing bracket arrives, and a single
interruption ruins the whole file. Each record is also fsynced the moment it is written, so
whatever is in the file is certainly still there.

**It does not affect scan speed.** Measured on the same target, 13.7 seconds with
live-write on and off alike -- disk writes are negligible next to network requests and page
rendering. The callback runs outside the scanner's lock, so concurrent detection goroutines
never queue up waiting for the disk.

You can also verify while it scans: take an injection point found earlier straight to
manual work, instead of waiting idly for the scan to end. `--out-dir` changes where the
output goes, `--no-live` turns it off.

---

## Safety controls

**Scope restriction.** Only the target host and its subdomains are inside the permitted
range, and that judgement is made once each in the crawler, in injection point generation
and in the HTTP transport. A redirect target has to pass the same check, so that a 302
cannot carry the scan outside the authorised range.

**Destructive link filtering.** Links containing keywords such as logout, delete or
reset-password are never visited. A scanner logging itself out, or triggering a real
deletion, is an incident in production.

**Read-only by default.** Only GET and HEAD requests are turned into injection points. A
POST form, or a JSON endpoint seen at runtime, is counted and named in the report but never
probed: the probe string is harmless, yet sending it means the form really was submitted --
a comment posted, a contact request filed, an order placed. `--test-post` opts back in, and
`--stored` implies it, because planting a stored seed means submitting a form. The web UI is
always read-only, with no switch for it.

**A header the user pinned is never probed.** A header probe replaces the header's value
with the probe string. Where `--user-agent` or `-H` has fixed a value -- the identifying
User-Agent or custom header a bug bounty program requires on every request -- that header is
dropped from the injection points, so no request ever goes out without it.

**Request header disguise.** The default User-Agent is a real Chrome one, and the full set
of `Sec-Fetch-*` and `Sec-Ch-Ua-*` headers is filled in. Changing the UA alone is not
enough: measured on the same target, changing only the UA still gave 403, and only the
complete set of headers got through, because what the CDN checks is the self-consistency of
the whole header set. The headless browser has to be changed too; by default it announces
itself as `HeadlessChrome`.

**A taint flowing into a query value of a URL does not count as an injection point.**
Third-party analytics pixels stuff the page URL, the title and the referrer into the query
string of their statistics request, so anything that reached the address bar "flows into
innerHTML". Content in that position is certain to be percent-encoded -- without encoding,
the address itself would fall apart -- so angle brackets never come out. Measured on one
insurance site, sending `<` in came back as `%253C`, doubly encoded. When this criterion
matches, execution has to be actually confirmed before anything is reported; one that
really does go through is still reported as "confirmed".

**Truncation by a cap must be said out loud too.** If any one of the three caps -- pages,
depth, request budget -- really did hold the crawl back, the ending states plainly how much
was truncated and which parameter to adjust. Without that, "no vulnerabilities found" is
read as "the site is clean" when in fact only a part was looked at -- the same class of
problem as being blocked and keeping quiet about it.

Worth mentioning in passing: for URLs that were not fetched because of a cap, the
parameters on those URLs **are still registered as injection points and are still
tested**; only the page itself was not fetched, so no further links are followed from it.
So what a cap limits is the discovery surface, not the detection surface.

**"the probe did not come back in full" is not the same as "protection holds".** The full
probe is more than two hundred characters, and on real sites parameters often have a length
limit or format validation, so a probe that does not come back in full is the normal case.
Judging that situation as "protection holds" silently discards a large batch of injection
points that should have been reported -- measured across five bounty targets, 684
reflections were 100% put into this class, yielding 0 findings.

The correct approach has three layers: the conclusions about the characters before the
truncation point are trustworthy in themselves and should not be thrown away wholesale;
when it does not come back in full, follow up with short grouped probes (the first group
tests only the four most critical characters and is just over thirty characters long, so
even harsh truncation very likely lets the whole thing come back); and the verdict is split
into three bands -- "injectable / encoded / probe not fully reflected" -- with the latter
two counted separately and accounted for separately at the end.

**Continuous blocking has to be cut short.** The number of consecutive blocks is counted
per host, and at the threshold that host is given up on and named in the report.
Consecutive counts are used rather than totals: once a WAF decides a source is suspicious
it blocks everything, and one normal response resets the count to zero, which distinguishes
"we have been singled out" from "an individual request hit a rule". The cost of not cutting
it short was measured -- one scan was blocked more than six thousand seven hundred times,
spinning against the firewall the whole way, and still gave "no vulnerabilities found" at
the end.

**Being blocked must be said out loud.** Nothing can be found once you are blocked, and
printing "no vulnerabilities found" at that point amounts to a false conclusion of safety,
far more dangerous than simply reporting an error. The scanner counts the blocks and
refuses to say that sentence when the result is not trustworthy.

**A path segment is an input just like a parameter.** Breadcrumbs, 404 pages, canonical
links and og:url all print the path back into the page verbatim, and a scanner that watches
only parameters sees none of this class. Every path is tested at each of its existing
segments plus a segment appended at the end, the latter specifically covering PATH_INFO
style routing and the kind of 404 page that "prints the unknown path out" -- a site without
a single query parameter may still carry a Reflected XSS. On by default, `--no-path` turns
it off.

The `/`, `\`, `?`, `#`, `%` and space in the probe have to be percent-encoded, because they
carry structural meaning inside a path; the remaining special characters must arrive
verbatim, otherwise there is no telling whether they survive in a path context. Injection
point generation and request URL assembly have to share one and the same splitting
function, otherwise "segment N" does not refer to the same stretch of path.

**There is a class of XSS that only goes through with two parameters together.** Parameter a
keeps only the left angle bracket and parameter b only the right one, and tested one at a
time both would be judged "protection holds", but as long as the two reflections are
adjacent the payload can be split in two, sent separately and joined on the page. One
stretch of template printing several parameters in adjacent positions is very common, and a
scanner that tests parameter by parameter finds none of them. The report gives the split
directly: `a=<` and `b=svg onload=alert(1)>`. On by default, `--no-combo` turns it off.

This round only judges "whether the two reflections are adjacent"; the context and the
character survival are reused wholesale from the per-parameter reconnaissance. The reason is
that when several character probes are sent at once, the left angle bracket in the earlier
probe throws the HTML lexer state off and the later parameter is misjudged as landing inside
a tag -- so the probes here are purely alphanumeric.

**Path injection points have to be folded by "shape", not by path.** `/blog/articleA` and
`/blog/articleB` have the same handler behind them, and testing article by article is doing
the same thing over and over. The normalisation rules recognise numeric IDs, UUIDs and
hashes, but they do not recognise a slug like `recession-proof-retirement-tips` -- measured
on a blog with more than five hundred articles, it blew up to more than seventeen hundred
path injection points, all of them pointing at the same stretch of code, and competing for
the same request budget as the query parameter endpoints that are actually worth testing.

The criterion is "how many distinct values have been seen at the same position under the
same parent path", and more than four marks it a routing placeholder segment, after which
that position is always folded. Position 0 is not folded: the top-level segment
distinguishes applications that are independent of each other (`/blog`, `/admin`, `/api`),
and mixing them would leave the whole site with a single path injection point, while its set
of values is limited in the first place and will not explode.

**Crawling and reconnaissance run in parallel, and an injection point is tested the moment
it is found.** Crawling a large site takes from a few minutes to tens of minutes (measured:
one round of dbs.com, 1441 pages). Waiting for the crawl to finish before testing shows no
result at all during that time, and pressing stop part way leaves nothing behind at all. Now
an injection point is handed to a reconnaissance goroutine as soon as it is found, and the
two things run at the same time.

**Parallelism does not add to the target's load.** The rate, the request budget and the
number of connections in flight are all managed by one and the same HTTP client: the rate
limit is a global token bucket, and in-flight concurrency has a global gate. Parallelism
only changes how the quota is distributed between the two stages, not the total -- otherwise
the `--concurrency` the user set would be quietly doubled, which is a textbook negative
optimisation. The gatekeeping test is `TestClientCapsInFlightRequests`.

The cost has to be stated clearly: the request budget is shared, and reconnaissance competes
with the crawl for the quota, so an extremely large site may end up crawling somewhat fewer
pages than it would in sequential mode. That trade-off is worth it -- better to start
producing results early than to spend the whole budget on crawling and test not one
parameter in the end. Use `--sequential` to go back to the old behaviour. `--confirm` mode
does not run in parallel: that mode really does send attack payloads, and interleaving it
with the crawl makes problems hard to attribute.

**A bundle has to be mined at three levels, not just the one the home page loads.** The
entry page of a single-page application often holds nothing but one `<div id=app>` and one
script, with not a single link, and crawling `a` tags alone gets nothing. The three levels
are:

1. **The front-end route table** -- configuration like `path: "/user/:id"` is written
   plainly in the bundle. React / Vue / Angular all converge on `path:`, so one rule covers
   all three, with JSX's `<Route path=>` counted as a second. A placeholder segment has to
   be filled with a concrete value before it can be requested, and `1` is used rather than a
   random string: a numeric ID is more likely to really exist, so what comes back is a real
   page rather than an error page.
2. **Lazy chunks** -- the home page loads only the entry chunk, and the remaining routes and
   API calls live in chunks that were never loaded. The chunk file names are written in the
   entry script. A relative path has to be resolved against **the directory the script itself
   sits in**; resolving it against the page URL lands it under the site root and nothing can
   be fetched at all.
3. **source map restoration** -- `sourcesContent` holds the original text from before
   bundling and minification, with parameter names, route definitions and API constants all
   laid out in the form a human wrote them. In a minified bundle every variable name has been
   reduced to a single letter and the bar for parameter name mining ("this script really does
   read the URL") cannot be cleared at all; once the original text is restored, it can be.

The three levels together have a global request budget (30 by default), because chunks
reference one another and without a boundary it would go round in circles until the whole
dependency graph had been walked.

**The graphical interface: `rscan serve`.** A single binary; once started, just open the
local address in the browser. The scan still runs on this machine and the requests still go
out from your own IP -- bounty programmes often require the scan source IP to be registered,
which a hosted scanner cannot do, and which would also make the service provider answerable
for every single scan.

The service only listens on loopback and only lets a one-time credential through. Any web
page on this machine can reach loopback, and without that gate any page at all could drive
the scanner into sending requests at any target -- that would be an open proxy. To use it
from another machine, wrap an SSH tunnel around it yourself; do not expose the port directly.

The interface offers **no** switch for `--confirm` (sending real attack payloads) or for
Stored detection. The first exposes the scan's signature to the WAF, and only a human can
judge whether that risk is worth taking; the second writes data into the target system. Both
should be asked for explicitly on the command line, not be a checkbox in the interface that
is easy to tick by mistake.

The command line and the interface run the same `internal/engine`. Implementing each side
separately would certainly drift -- a false positive fixed on the command line would still
be there in the interface.

**Reconnaissance takes only four routes: the crawler, script mining, web archives and
technology fingerprints.** It does not brute-force paths or directories. The cost is
explicit: for an API-only host whose root returns no content and which has no inbound links
either, we cannot discover its entry points -- hosts of this kind leave no footprint in the
archives either, because archives accumulate by real traffic. Faced with such a target, the
scanner states plainly which class of situation it is, rather than suggesting you raise the
depth (raising it also gives zero); the correct approach is to feed in the known interface
URLs with `--url-file`, which can be used on its own without a scan target.

**The range an archive query covers must hug the scope.** Archive APIs all sort and then
truncate what they return, so querying for a subdomain target by its registered domain lets
the busiest sibling subdomain eat the quota, and everything that does come back is then
blocked by the scope. Measured while scanning `dg.example.net`, querying by `example.net`
returned 60000 entries of which 0 belonged to the target host. So URL sources are queried by
scope, and only subdomain sources are queried by registered domain.

**Only Reflected and DOM are run by default.** These two are the mainstay in practice and
are read-only throughout: no data is written to the target. Stored has to push content into
the target's database and needs an extra round of seed planting plus a full re-crawl of the
site, so its cost and its risk are out of proportion, and it was changed to opt-in
(`--stored`). When it is on, a clear notice is printed before the scan, and everything
written carries an `rscan` prefix so it can be cleaned up. Blind is the same: it is only
sent when `--blind-url` is given.

**Interrupt protection.** After a Ctrl+C, no new task is started; the results already found
are written into a report before it finishes.

---

## Command-line flags

| Flag | Default | Description |
| --- | --- | --- |
| `--confirm` | off | go on past reconnaissance to send attack payloads and verify them in a browser. exposes the scan's signature |
| `--param-fuzz` | off | try candidate parameter names in bulk against known endpoints. request-heavy and trips protection easily |
| `--no-fingerprint` | off | turn off technology identification and known entry point probing |
| `--no-render` | off | do not render pages while crawling, about three times faster but misses a great many findings on front-end-rendered sites |
| `--no-passive` | off | turn off web archive queries |
| `--passive-endpoints` | 800 | how many endpoints to adopt from the archives at most, those with parameters first |
| `--passive-subdomains` | off | additionally collect subdomains from certificate transparency and passive DNS |
| `--max-hosts` | 40 | how many hosts a wildcard scan scans at most |
| `--pages-per-host` | 40 | how many pages to crawl per host at most in a wildcard scan, 0 means unlimited |
| `--allow-private` | off | allow scanning hosts that resolve to an internal address |
| `--blind-url` | none | blind callback URL, plants payloads carrying a unique ID and prints the lookup table |
| `--scope, -s` | none | extra hosts the scan may reach, supports `*.example.com`, repeatable |
| `--exclude` | none | skip URLs matching this regex, repeatable |
| `--include` | none | only scan URLs matching this regex, repeatable |
| `--url-file` | none | read a list of known URLs from a file, one per line; usable on its own, with the target and the scope derived from the list itself |
| `--depth, -d` | 3 | crawl depth |
| `--max-pages` | 5000 | max pages to crawl. most sites hit `--max-requests` first |
| `--max-requests` | 60000 | global request budget. the master gate on coverage; the archive endpoint and script quotas are both derived from it |
| `--concurrency, -c` | 10 | number of concurrent requests |
| `--rate` | 20 | max requests per second, 0 means no rate limit |
| `--timeout` | 15s | per-request timeout |
| `--header, -H` | none | extra request header, repeatable |
| `--cookie` | none | Cookie request header, also synced to the headless browser |
| `--no-browser` | off | do not start a browser at all, which also disables DOM detection and page rendering |
| `--browser-path` | auto | path to Chrome or Edge |
| `--browser-tabs` | 4 | number of concurrent headless browser tabs |
| `--stored` | off | additionally turn on Stored detection (that detection writes data to the target). implies `--test-post`, because planting a seed means submitting a form |
| `--test-post` | off | also test write requests (POST forms, JSON endpoints). off by default: the probe is harmless, but the form really is submitted |
| `--no-path` | off | do not treat URL path segments as injection points |
| `--no-combo` | off | do not run multi-parameter combination injection detection |
| `--sequential` | off | start detection only after the crawl has fully finished, not in parallel |
| `--no-dom` | off | turn off DOM detection |
| `--out-dir` | `.` | output directory for the live-write files |
| `--no-live` | off | turn off instant live-write |
| `--json` / `--html` | none | output path for the full report after the scan ends |
| `--fail-on` | none | exit with code 1 when a vulnerability of this severity is found |
| `--verbose, -v` / `--quiet, -q` | off | verbose progress / do not print progress |

Exit codes: `0` normal, `1` matched the `--fail-on` gate, `2` a runtime error.

---

## How to set the parameters

Coverage is decided jointly by the two gates `--max-requests` and `--max-pages`, and **on
the vast majority of sites the former binds first**; `--depth` is usually not the
bottleneck.

Measured on a research site (depth 3): crawling 89 pages used 5491 requests, about 62 per
page -- the vast majority of the requests go on injection point reconnaissance, not on
fetching the pages themselves. `--max-pages` defaults to 5000 so that the request budget is
the only adjustment knob in every realistic situation; its own job is only to block
bottomless crawls like paging through a calendar.

The budget defaults to sixty thousand, set from the largest scan measured. One wildcard scan
of a large portal crawled 1502 pages, 4355 endpoints and 20584 injection points, with DOM
detection still to run on 8522 pages; the old budget of twenty thousand ran dry as soon as
the per-parameter reconnaissance had finished, and **the whole DOM round never sent a single
request** -- the DOM conclusion in that report was empty, not "no problem".

The budget also decides two further gates: the archive endpoint quota (budget × 64% ÷ 4) and
the in-site script quota (3‰ of the budget). Sixty thousand corresponds to 9600 archive
endpoints and 1800 scripts.

**So if you want to scan more fully, adjust `--max-requests`.** When the budget is exhausted
the scan stops part way, and the report says so plainly -- when you see that sentence, the
conclusion this time covers only a part.

The cost is time: the default rate limit is 20 requests per second, so sixty thousand
requests take fifty minutes just to send, and with rendering and browser verification on
top, one scan of a large target may take two or three hours. Small targets are unaffected --
the budget is a cap, not a quota, and it ends when the scan is done.

Below is a measurement from a case where the page cap really did bind first (the same
front-end-rendered site, rendering on):

| depth | max-pages | pages crawled | endpoints | injection points | time taken |
| --- | --- | --- | --- | --- | --- |
| 2 | 10 | 10 | 34 | 59 | 34s |
| 2 | 30 | 31 | 43 | 79 | 54s |
| 3 | 60 | 61 | 65 | 147 | 2m11s |

Setting depth to 2 and setting it to 3 crawled the same number of pages, because both runs
hit the page cap first. In a configuration like `--depth 5 --max-pages 25` the depth is a
mere formality -- the page budget is spent on the first and second levels, and the third
level onwards is never reached at all.

**What the page cap cuts away is not parameters, it is the discovery chain.** Links beyond
the cap are still registered as injection points, and the injection points produced from
archive URLs are kept in their entirety. What is really lost is the rendering, the script
mining, the runtime network capture and the technology identification on those pages -- and
those are exactly the sources of new endpoints. So fewer pages does not mean missed
parameters, it means missed endpoints.

**Is rendering worth it.** Same depth 2 / 30 pages:

| | endpoints | injection points | time taken |
| --- | --- | --- | --- |
| `--no-render` | 29 | 47 | 19s |
| default (rendering) | 43 | 79 | 59s |

Three times the time for 68% more injection points. It has to be on for front-end-rendered
sites; for traditional server-rendered sites it can be turned off for speed.

**With rendering on, `--concurrency` is the throughput knob**, not `--browser-tabs`.
Rendering happens inside the crawl goroutines, so how many pages can be rendered at once is
decided by the concurrency:

| concurrency | tabs | time taken |
| --- | --- | --- |
| 3 | 8 | 1m2s |
| 8 | 8 | 41s |
| 8 | 4 | 49s |

The number of tabs must be **no lower than** the concurrency, otherwise it becomes a second
bottleneck.

**`--rate` governs the reconnaissance stage, not the crawl stage.** During the crawl most of
the time goes on waiting for pages to render, and the request rate stays far below the cap.
But the reconnaissance stage is one request per injection point, and with thousands of
injection points `--rate` decides the total time directly: 4076 injection points take 17
minutes at `--rate 4` and 3 minutes at `--rate 20`.

A few configurations you can use as they are:

```bash
./rscan https://target.com/ --depth 3 --max-pages 200 -c 10 --browser-tabs 10
```

```bash
./rscan https://target.com/ --depth 2 --max-pages 60 -c 6 --browser-tabs 6 --rate 8
```

```bash
./rscan https://target.com/ --no-render --depth 4 --max-pages 400 -c 15 --rate 25
```

The first is the default scenario, balancing coverage and speed. The second lowers the pace,
suited to a target with protection or one you would rather not disturb. The third trades
rendering away for speed, suited to traditional server-rendered sites.

---

## Code layout

```
cmd/rscan/            command-line entry point
cmd/rscan-testapp/    bundled practice-target server
internal/
  config/    scan configuration, the scope gate, the browser request header fingerprint
  model/     the common data structures that move between the layers
  block/     recognising WAF and CDN block pages
  httpx/     HTTP client bound by the rate limit and by the budget
  crawler/   crawling, form parsing, script mining, robots and sitemap, technology fingerprint hook-up
  fingerprint/ identify the product from response features, give the entry points that product is known to expose
  passive/   web archives and passive intelligence sources: Wayback, Common Crawl, OTX, URLScan, certificate transparency
  hosts/     host discovery for wildcard scans: liveness probe, internal-address filter, merge by content
  detect/    reflection location, the context recognition state machine, character survival probes
  payload/   select or suggest payloads by context and by character survival
  verify/    headless browser: render and harvest links, runtime network capture, execution confirmation, DOM taint tracking
  scanner/   orchestration of the two modes, reconnaissance and verify
  report/    JSON / HTML / terminal report
  web/       server and front end of the local web UI (rscan serve)
  testapp/   bundled practice target, with known vulnerabilities and endpoints where the protection is correct
```

### Context recognition

`internal/detect/context.go` is an HTML lexical state machine that gives the syntactic
position of every reflection site in a single pass. It covers 15 contexts, several of which
are easy to get wrong and decide success or failure outright:

- `</script>` terminates the script block even when it appears inside a JS string. A back
  end that only escapes quotes and does not filter the script closing tag gets broken
  through right here.
- A closing tag must not re-enter RCDATA, otherwise everything after `</script>` keeps being
  treated as script.
- `<!-- -->` and `<!DOCTYPE>` have different end conditions, and mixing them up makes the
  verdict wrong for the whole rest of the page.
- Single-quoted strings, double-quoted strings and template literals have to be tracked
  separately; using the wrong quote when escaping does not work.

When the same parameter lands in several places, the report picks the one easiest to exploit:
bare JS and an event handler are code already, a JS string is only one closing quote away,
while a URL attribute is limited both by protocol validation and by a user click.

### Adding a new payload template

Add an entry to `templates` in `internal/payload/payload.go`:

```go
{
    Name:     "html-marquee-onstart",
    Contexts: []model.Context{model.CtxHTMLText},
    Requires: []byte{chLT, chGT, chEq, chLP, chRP, chSp},
    Body:     "<marquee onstart=alert(" + phToken + ")>",
    Auto:     true,
    Note:     "an alternative tag for when both svg and img are blocked",
},
```

`Requires` lists the characters that must survive verbatim, and the probe uses it to judge
whether this entry is usable. The order of the list is the priority. Placeholders: `{{T}}`
the token, `{{Q}}` the quote of the current attribute, `{{TAG}}` the RCDATA tag name,
`{{IMP}}` a dynamic import of a base64 payload.

Templates come in two tiers. `TierDirect` is the plain form, short and readable;
`TierEvasive` base64s the whole code so no keyword is visible in the request, for dealing
with a WAF that blocks by signature. In reconnaissance mode both tiers appear among the
suggestions; in `--confirm` mode the plain form is tried first and it only escalates once
blocked.

---

## Limitations

- **WAF bypass still needs a human.** The evasion tier has only one encoding transformation.
  Faced with stricter rules, mixed case, split injection and protocol-level tricks still
  have to be done by hand -- which is one of the reasons no payload is sent by default.
- **Blind cannot prove itself.** The callback arrives at your own server; the scanner's only
  job is to record the planting position clearly, and once a callback arrives you look it up
  by ID.
- **CSP is not analysed.** When the target has a strict CSP many payloads will not execute,
  and there is currently no separate parsing and reporting of policy strength.
- **Front-end route clicking is not covered.** Rendered links and runtime requests are both
  captured, but asynchronous calls that only fire when a button is clicked are not yet.
  Solving it properly would mean simulating interaction.
- **A JSON API cannot be verified in a browser.** A JSON request body cannot be replayed
  with a form, so in `--confirm` mode results of this kind honestly stop at probable rather
  than pretending to be confirmed.
- **The rate limit does not cover the browser, and there is no back-off.** Requests the
  headless browser makes bypass `--rate`, and the scanner does not slow down when the target
  answers 429 -- it counts those responses and reports them, nothing more.
- **No proxy flag.** The HTTP client honours `HTTP_PROXY` and `HTTPS_PROXY`; the headless
  browser receives no proxy setting from rscan.
- **`--no-passive` does not cover wildcard host discovery.** It gates the archive query stage
  and nothing else. A wildcard target reaches the host-discovery step regardless, and that step
  queries all seven third-party sources -- Wayback, Common Crawl, OTX, URLScan, crt.sh,
  CertSpotter and HackerTarget. Pass concrete hosts when the target must not be disclosed.
- **Scope cannot be narrowed to a single host.** A target host always brings its own
  subdomains into scope and no flag turns that off; `--include` and `--exclude` are the way to
  hold a scan to one host or to a set of paths.

---

## Development

```bash
go test ./... -timeout 40m
```

`-timeout` cannot be left out. The `internal/scanner` package takes about twenty minutes
(measured at 1175 seconds; it holds a great many end-to-end cases that really start Chrome),
while `go test`'s default timeout is 10 minutes, so plain `go test ./...` gets cut off part
way, spews a pile of goroutine stacks and then reports FAIL -- it looks as if the tests are
broken when in fact there just was not enough time.

Use short mode when you are in a hurry:

```bash
go test ./... -short
```

Short mode skips the cases that need Chrome started and finishes in tens of seconds.

A few more cases are skipped by default and have to be turned on explicitly:

- `RSCAN_LIVE=1` -- really connects to the archive services to check whether the Wayback route works (about two and a half minutes, depends on the public internet)
- `RSCAN_REAL_JS=<path>` -- uses a real script to check message handler mining

A few of the key tests:

- `TestReconSendsNoAttackPayload` -- not a single request carrying an attack signature is sent in reconnaissance mode
- `TestScannerNeverTouchesDangerousEndpoints` -- never touches a logout or delete interface at any point
- `TestNoFalsePositivesOnSafePages` -- not one item is reported on pages where the protection is correct
- `TestMineEndpointsAssociatesParams` -- reads endpoints and parameters out of real URL concatenation code
- `TestDetectsWSO2FromFaultJSON` -- identifies the product from a JSON error response and locates the vulnerable endpoint
- `TestNoFalsePositiveOnPlainPage` -- an ordinary page is not forced onto some product
- `TestIsPublicDomainProtectsInternalAssets` -- an internal target is never sent off to query third-party archives
- `TestAbsorbPassivePrefersParameterized` -- when the archives exceed the budget, the endpoints with parameters are kept first
- `TestSameSiteRejectsLookalikes` -- look-alike domains in the archive results are rejected
- `TestLiveWriterEachLineStandsAlone` -- every record written to the live-write file is complete and parseable
- `TestOnFindingCalledOutsideLock` -- the live-write callback holds no lock, so it does not slow the scan down
- `TestURLAttrRequiresValueStart` -- the javascript: pseudo-protocol only counts when the reflected value is at the start of the URL
- `TestDedupeByContentMergesIdenticalHosts` -- only one of the subdomains with identical content is scanned
- `TestPerHostPageCap` -- a large site cannot eat the whole budget, so the other hosts still get a chance
- `TestDOMCoverage` -- all 17 DOM cases in the practice target must be detected
- `TestTaintSuffixNoPrefixCollision` -- the taint suffix is fixed-length, so numbers do not cross over even past 26 slots
- `TestTemplateInjection` -- client-side template injection is recognised
- `TestURLSinkRequiresTaintAtStart` -- a taint landing in the middle of a URL does not count as an injection point
- `TestDOMPatternCapping` -- one and the same data flow does not flood the report
- `TestBlockedScanNeverClaimsSafe` -- never says "no vulnerabilities found" when blocked
- `TestLargePageNeverBlocked` -- a normal page that mentions cloudflare in its body is not misjudged
- `TestEveryRequiredCharIsProbed` -- every character a template requires must have been probed
- `TestHTMLReportEscapesPayloads` -- the report itself cannot be broken through by a payload

Go 1.26 or later is required, plus Chrome or Edge installed on the machine.

---

## Licence

[AGPL-3.0](LICENSE).

Free to use, modify and distribute. One thing to watch: if you change the code and offer the
changed version to others as a network service, the AGPL requires you to publish the full
modified source along with it. Using it on your own machine, or internally, does not trigger
that clause.
