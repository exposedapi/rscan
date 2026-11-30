# r1scan

r1scan 是 [rscan](../README.md) 的二开版本。

rscan 本身是一套成熟的 XSS 扫描器 —— 三类漏洞的覆盖、无害探针的设计、
归档情报的用法都已经打磨得很细。r1scan 不改它的这一部分，只在外面**补三块**：

| 问题 | r1scan 的做法 |
| --- | --- |
| 扫不到 XSS，因为**入口没收集全**（路径、目录、隐藏参数） | 主动端点发现：词表爆破 + 软 404 标定 + 技术指纹优先 + 隐藏参数挖掘 |
| 给一个 URL **延申不下去**，走不到更深的页面 | 深度扩张：翻页、前端路由、JSON 接口、路由表 |
| **DOM 型发现不了** | DOM 专项：扩展运行时钩子 + 静态数据流分析 + 浏览器验证 |

核心约束有两条，贯穿整个实现：

**一、绝不影响原来的 rscan。** 新增能力全部发生在 rscan 引擎**之前**（把入口找出来）
或**之后**（对已抓到的页面做专项检测）。引擎本身一行没改，
所有改动都在新增的包与新增的命令行入口里：

```
cmd/r1scan/            新命令行入口（原来那个 cmd/rscan 一字未动）
cmd/r1scan-fixture/    新验证靶场（原来那个 cmd/rscan-testapp 一字未动）
internal/memguard/     内存软上限，从 cmd/rscan 里提出来复用
internal/r1scan/       全部新增能力
```

即使某一层完全关掉或者出错，rscan 原本的抓取、侦察、反射型/存储型/DOM 判定
照原样跑完。**新增能力只可能让结果更全，不可能让结果更少。**

**二、额度独立。** 新增各层的请求额度从总预算里按比例单独划分（默认
端点发现 25%、深度扩张 10%、参数挖掘 8%、DOM 专项 3%），不会把主引擎的配额
悄悄吃掉。用 `--baseline` 可以一次关掉全部新增层，得到与 rscan 一字不差的行为，
便于对照两次扫描的差别。

---

## 快速开始

```bash
# 构建
go build -o r1scan.exe ./cmd/r1scan

# 全量模式（默认）
./r1scan.exe "https://target.example/" --max-requests 60000

# 对照模式：只跑 rscan 原本的流程
./r1scan.exe "https://target.example/" --baseline

# 通配符 + 增强
./r1scan.exe "*.example.com" --max-hosts 40 --pages-per-host 40

# 只要资产清单，不要漏洞报告
./r1scan.exe "https://target.example/" --inventory --json out.json
```

原有的 rscan 开关一个不少，含义完全一致（`--depth`、`--max-requests`、
`--cookie`、`--header`、`--confirm`、`--blind-url`、`--stored`、`--scope` …）。

### 图形界面

```bash
./r1scan.exe serve            # 默认端口 7319, 自动打开浏览器
./r1scan.exe serve --port 7319 --no-open
```

这是 **r1scan 自己的一套界面**，和 rscan 的那套完全分开：独立的包
（`internal/r1ui`）、独立的端口、独立的数据目录（`%APPDATA%\r1scan`）、
自己的一份前端资源。二开版本共用原版界面是错的 —— 加一个开关就要动到
原版代码，原版一调整两边还会互相牵扯。

它也不是 rscan 界面的翻版。rscan 的界面是"一次扫描一张结果表"，
而 r1scan 多出来的一整类是**资产**（端点、前端路由、接口、被服务端接受的参数、
DOM 静态线索）—— 这些东西不是漏洞，但它们是下一次扫描的弹药，
所以单独一页列清楚、能单独导出。

界面结构：

```
左栏    这次扫描的配置, 含四个增强层各自的额度 (每层都能单独关掉或调比例)
上栏    流水线: 技术指纹 -> 端点发现 -> 深度扩张 -> 预侦察 -> 参数挖掘
                -> 主引擎 -> DOM 专项 -> 汇总结论
        每一步的实时进度单独可见, 标着"新增"的是 r1scan 多出来的步骤
下方    资产 / 漏洞 / 日志 三个页签, 右上角两个导出按钮
```

界面里的扫描**不带** `--confirm` 和 `--stored`（和 rscan 界面一样，
这两个开关只在命令行上显式要求），所以 DOM 结论是 `probable` 级；
命令行加 `--confirm` 才会发真实载荷、把结论提到 `confirmed`。

前端不用框架、不用构建步骤：一个 `index.html` + 一份原生 JS + 一份 CSS，
全部内嵌在二进制里。改文案不必先装工具链。

#### 主引擎那一格为什么会"卡住"很久

界面上"主引擎"这一步内部包含抓取、逐参数侦察、DOM 检测三大块，其中
**DOM 检测在大站点上要跑几千个页面**：目标数按"页面 + 带参端点"算，
实测一个门户站是 3685 个，每个都要用浏览器打开并跑完污点追踪，
是整轮扫描里最耗时的一步。

所以界面做了两件事，而不是让人干等：

1. **实时说明现在在干什么**——流水线下面那条状态栏会显示
   「主引擎 · 抓取页面 128 / 340」「主引擎 · DOM 检测 3685 个页面」，
   右侧还有"已用时 / 最近一次活动几秒前"。这条说明是把引擎自己的日志
   翻译过来的，引擎代码一行没改。
2. **能把它压住**——界面上「主引擎 DOM 检测最多测几页」默认 300，
   命令行是 `--engine-dom-max-pages`。压下来时扫描会明确报出
   "目标有 N 个，只测了前 M 个，其余这次没测，结论是空白不是没问题"。

注意别和增强层的「DOM 专项」混了：那是 r1scan 自己加的检测层
（`--dom-max-pages` / `--dom-share`），与引擎自带的这一轮是两回事。

---

## 一、端点侦察：把"没人提到过的地方"找出来

### 问题

rscan 的入口全部来自**别人提到过的地址**：页面上的链接、sitemap 里声明的路径、
归档里存过的 URL、脚本里拼出来的接口。这套路子覆盖面其实不小，
但它有一个结构性上限 ——

> **没有任何人提到过的地方，它永远看不见。**

而后台入口、内部接口、测试页面、备份文件恰恰全是这一类：开发者自己知道地址，
不会把它写进导航，更不会让它进 sitemap。

### 做法

**1. 软 404 标定（这一步做不对，整层就是噪声源）**

先用几个必然不存在的路径问一遍，把"这个站点上不存在的东西长什么样"记下来。
指纹取 **状态码 + 内容类型 + 归一化正文的哈希 + 长度桶**，
归一化会吃掉时间戳、十六进制 ID、长数字串、CSRF 令牌 ——
不吃掉的话同一个软 404 页面的两次响应哈希永远不同，标定就失效了。

实测过的几种 catch-all 形态（都靠标定区分）：

```
SPA 前端:  任意路径返回 200 + 同一个应用外壳
网关:      任意路径返回 200 + 一个固定的 JSON 错误体
反向代理:  任意路径 302 到登录页
部分站点:  任意路径返回 403 + 统一拦截页
```

**2. 技术指纹优先**

开扫之前先问一次根地址，从 `Server` 头、`X-Powered-By` 这类响应头、
以及正文特征里认出产品，然后**优先试产品专属路径**：

```
Spring Boot  ->  /actuator/env  /actuator/mappings  /actuator/heapdump  /jolokia/list
Jenkins      ->  /script  /manage  /api/json  /computer/(master)/systemInfo
Nacos        ->  /nacos/v1/auth/users  /nacos/v1/console/namespaces
WordPress    ->  /wp-json/wp/v2/users  /xmlrpc.php  /wp-content/debug.log
Tomcat       ->  /manager/html  /host-manager/html
Kubernetes   ->  /api/v1/namespaces  /apis  /healthz
...（词表里认得三十多种产品）
```

认出门后面是什么只需要一个请求，而它决定了接下来几百个请求该往哪个方向打。

**3. 递归展开 + 逐主机轮转**

命中目录之后往下再试一轮。递归有两道闸：目录数上限（40）与路径深度上限（2）——
递归是端点发现里唯一会指数增长的一步，不设限的话一个目录下命中十个目录，
两层就是六十万请求。

发牌是**逐主机轮转**的：外层是词、内层是目录。预算不够时结果是
"每个主机都浅扫了一遍"，而不是"第一个主机深扫、其余一个词都没轮到"。

**4. 命中之后的四件事**

- **挖链接**：目录列表、调试页、错误页里的地址全部收进抓取队列（零额外请求）；
- **挖参数名**：响应里的 `?a=1&b=2` 与 JSON 键；
- **扩展名补测**：对带点的词补 `.bak .old .swp .sql .zip .env .json …`；
- **分类留档**：`page / directory / json / script / text / gated / error / redirect`。

**5. 被拒绝的路径单独算**

401/403 是**入口线索**（"这里有东西"），不是噪声 —— 但有个前提：
如果试过的路径里六成以上都被拒绝，那是网关的站点级策略，不是单条线索。
这一层会先做软 404 标定、再判拦截（顺序反过来会把真实 403 一起吃掉），
并对"被拒绝"的比例做统计，超过阈值就整体降级。

### 隐藏参数挖掘

一个接口往往接受十来个参数，而页面上只写出来两三个：

```
/api/search?q=...                                       页面里写着 q
/api/search?q=..&debug=1&callback=cb&theme=dark&from=...  只有脚本里才知道
```

两件事：

**挖名字** —— 从九处来源收集候选：URL 查询串、JSON 键、脚本里的
`getParameterByName("x")`、**Swagger/OpenAPI 的 parameters 段**、
**GraphQL introspection 的字段名**、脚本里的字符串数组 `["a","b","c"]`、
表单字段、API 错误信息里的"参数 x 必填"、以及脚本里 `location.search` 的处理代码。

**发出去问一遍** —— 光有名字不够，名字可能属于别的接口。真正的判据是
"把这个名字拼上去，响应有没有变化"：取值原样回显 → 确认存在；
取值没回显但响应变了（状态码/长度/正文摘要）→ 参数被服务端读取了。

一次请求能问好几个参数：同一批里每个参数拿到的取值不同，
响应里出现哪一段就知道是哪个参数被回显了。取值只用字母数字，
不含特殊字符 —— 这一步只想知道"参数存不存在"，掺进尖括号只会把 WAF 招来。

---

## 二、爬取深度：把"HTML 里没有的东西"接出来

### 问题

rscan 的爬虫是广度优先的，页面上写着的 `<a href>` 它都能跟到底。但有一整类地址
**根本不在 HTML 里**，页面上一个链接都没有：

```
单页应用的路由      /#/admin/users   服务端永远看不到 # 后面的东西，爬虫也看不到
分页的下一页        /list?page=2     页面上只有"下一页"按钮，没有 href
JSON 接口返回的地址  {"next":"/api/list?page=2","items":[{"url":"/d/1"}]}
前端路由表          [{path:"/dashboard"},{path:"/profile/:id"}]
接口版本与字段      /api/v2/...      只出现在脚本里的一次拼接中
```

这些地址的共同点是：**必须真的发一次请求才拿得到**。

### 做法

在引擎之外跑一小轮"拉取 → 挖 → 再拉取"的循环，把挖到的东西当种子喂回给引擎。

**翻页发现** 分两种情况，少一种就漏掉一整类站点：

- 地址里已经有分页参数（`?page=1`）→ 直接把取值往后推；
- 地址里没有分页参数 → 翻页控件是 JS 生成的，页面上只有个按钮。
  这时先确认"这个页面看起来像列表"（页面上有翻页痕迹：`下一页`、`pagination`、
  `load more`、`el-pagination`、`rel="next"` 等二十多种标记），
  再自己拼上 `?page=2` 去试。

两种情况都要**确认第 2 页的内容真的不一样**才算数（比的是去掉数字与空白之后的
页面骨架）。很多站点对超范围的页码直接返回第一页，不确认的话会把同一个页面
登记几十次，把注入点配额吃光。

**前端路由** 三种写法都要认：`#/x`、`#!/x`、`#!x`，把开头的 `#` 与 `!` 逐个剥掉，
剩下的必须是以 `/` 开头的路径。登记的地址用 `origin + 路由路径`，不带 `#` ——
单页应用的服务端通常对任意路径返回同一个外壳，这样登记出来的地址普通抓取器
能直接请求，DOM 检测层也能打开。

**路由表** 从脚本里的 `path:"/x"` 取：

```
/dashboard       普通路由，直接收
/profile/:id     模板路由不能直接访问，但去掉参数后的前缀 /profile/ 是真实目录
/a/*  /a/(x|y)   通配与分组语法不是真实路径，丢掉
```

**JSON 里的地址** 按"键名像不像装地址的"（`url/href/next/page/redirect/...`）
分级筛选，键名不像、值里也没有查询串的深层路径丢掉 ——
一个 JSON 响应里几十个字符串值大半是枚举和文案，全收进来是噪声。

**Next.js 分包** `__NEXT_DATA__` 里的 `buildId` 能推出
`/_next/data/<buildId>/<path>.json`，那是页面的数据源。

---

## 三、DOM 型：三层互补

### 为什么需要第三层

rscan 自带的 DOM 检测已经能追 6 类输入源和一批接收点，覆盖了绝大多数常见写法。
r1scan 补的是它够不到的那几处，三层互相补位：

**1. 扩展运行时钩子**（`deepdom/hookjs.go`）

多挂一类接收点，与 rscan 自带的钩子用**不同的全局变量名**（`__r1*`），
两者可以同时注入互不干扰：

| 类别 | 补的内容 |
| --- | --- |
| 事件处理器属性 | 全部 `on*`：`setAttribute("onXXX", v)`，以及 `el.onclick = v` 赋值（把 `on*` 属性改成访问器，赋值时记一笔，值照常存下来） |
| HTML 接收点 | `svg.innerHTML`、`style.cssText`、`script.text`/`textContent`、`document.createElement` 链 |
| URL 属性 | `area.href`、`button.formAction`、`embed.src`、`track.src`、`media.src`、`source.srcset`、`base.href` |
| 请求与通道 | `fetch.url`/`fetch.body`、`XHR.open`/`XHR.send`、`WebSocket`、`EventSource` |
| 二级跳转 | `postMessage` 转发（A 处理器收下再转给 B，真正的执行发生在下一跳） |
| jQuery | 在原有的 `html/append/...` 之外补 `load`、`ajax`、`get`、`post` |
| 输入源 | 多两处：`history.state`、`URLSearchParams` |

交互事件也从原来的一批扩到二十来种：`dblclick`、`auxclick`、`contextmenu`、
`pointerdown`、`keydown/keypress/keyup`、`cut/copy/paste`、`drop`、`touchstart`，
外加"只点不会提交表单、不会导航的按钮"（`type=button`、`role=button`、`.tab`）。

**2. 静态数据流分析**（`deepdom/static.go`）

运行时钩子只能看见"页面真的执行到的那一行"。压缩产物里惰性加载的代码路径、
需要特定条件才走到的分支，跑一遍是碰不上的。

静态这一层把脚本本身读一遍，找出"源 → 变量 → 接收点"的赋值链：
15 类输入源 × 30 个接收点，在接收点周围 400 字符的窗口里找源，
找不到就跟变量链（最多三跳），压缩产物是一整行、所以窗口必须设限。

判定区间必须**同时覆盖"接收点之前"和"接收点本身"** ——
真实写法里源就在接收点的参数上：

```js
el.setAttribute("onerror", location.hash)     // 源在参数里
s.text = location.hash                         // 源在等号右边
```

只看前缀的话这些一行式赋值全部漏掉，而它们恰恰是最常见的形态。
反过来，落在接收点代码块**内部**的源不算：`location.href = x` 里等号左边的
`location.href` 是接收点自己，不能因为它叫这个名字就报一条数据流。

静态结论一律标 `possible` + Medium —— 它只是"代码里看着像"，
不是漏洞，是给人接着看的线索。

**3. 浏览器验证**（`deepdom/browser.go`）

把一层污点串塞进各个输入源，打开页面看它有没有流到接收点：

```
片段:   #<taint>   #?q=<taint>   #/<taint>   #!/<taint>
查询串: ?q= / ?search= / ?name=
非 URL: window.name / localStorage+sessionStorage / history.state / postMessage
```

污点串刻意只用字母数字：这一步只判断"数据有没有流到危险位置"，
掺进尖括号只会被 WAF 拦下，让判定无从进行。

判定与 rscan 口径一致，不夸大：

| 观察到什么 | 结论 |
| --- | --- |
| 污点触发了代码执行（钩子 + 浏览器级对话框事件双重确认） | `confirmed` / Critical |
| 污点到达危险接收点，但没观察到执行 | `probable` / High |
| 只有静态数据流 | `possible` / Medium |

`postMessage` 源用一个 sandbox 且不带 `allow-same-origin` 的 iframe 当发送方，
它的源是 `"null"`，等同于一个外部站点 —— 只有真的不校验来源的页面才收得下。
自己发给自己时 `e.origin` 就是页面自身的源，任何来源白名单都会放行，
那会把"凡是不检查来源的页面"全报成漏洞。

**4. 同一种数据流最多报四条**

站点的页面通常由同一套模板生成，同一条数据流会在几十个页面上重复。
实测一个 76 页的靶场上，同一条"URL 反映射进 `a.href`"的数据流被确认了 61 次 ——
那是同一个根因，不是 61 个漏洞。折叠掉的条数**如实报出来**，
免得使用者以为只报了 4 处。这条口径沿用 rscan 对 DOM 结果的处理方式。

---

## 新增开关

| 开关 | 默认 | 说明 |
| --- | --- | --- |
| `--baseline` | 关 | 只跑 rscan 原本的流程，关掉全部新增层（做对照用） |
| `--deep` | 开 | 总开关，`--baseline` 会覆盖它 |
| `--no-endpoints` | — | 关闭主动端点发现 |
| `--no-expand` | — | 关闭深度扩张 |
| `--no-param-mine` | — | 关闭隐藏参数挖掘 |
| `--no-deep-dom` | — | 关闭 DOM 专项 |
| `--dir-depth` | 2 | 端点发现的递归层数 |
| `--endpoint-share` | 25 | 端点发现占请求预算的百分比（1–60） |
| `--expand-share` | 10 | 深度扩张占请求预算的百分比（1–40） |
| `--param-share` | 8 | 参数挖掘占请求预算的百分比（1–30） |
| `--param-batch` | 4 | 参数挖掘每批试几个名字（调大省请求，但可能漏掉"不认识就整体拒绝"的接口） |
| `--dom-share` | 3 | DOM 专项的浏览器访问次数占请求预算的百分比（1–20） |
| `--dom-max-pages` | 150 | **DOM 专项**（r1scan 自己的那层）最多看几个页面 |
| `--engine-dom-max-pages` | 0 | **主引擎自带的 DOM 那一轮**最多测几个页面。0 = 不限（与 rscan 一致）。大站点上它是整轮扫描里最耗时的一步 |
| `--dom-no-browser` | 关 | DOM 专项只做静态分析，不开浏览器（结论降级为线索） |
| `--dir-wordlist` | 空 | 外部端点词表，每行一个路径；内嵌词表仍会一起使用 |
| `--inventory` | 关 | 结束时打印完整资产清单（目录/接口/参数） |

用 `--json out.json` 时，增强层的全部原始素材会另外写到
`out.json.r1scan.json`：端点发现命中的每一个路径、挖出的每一条前端路由与接口、
每一个确认可用的参数、以及 DOM 专项的静态线索。

单独留一份是有意的：这些东西的价值不只在"这次扫到了什么"，
还在于"下次扫同一个目标时可以直接当种子喂进去"。它们是**资产**，不是结论 ——
混进漏洞报告里只会把真正的发现淹掉。

---

## 验证

### 内置靶场

```bash
# 原靶场（反射型/存储型/DOM 型/SPA）
go run ./cmd/rscan-testapp -addr 127.0.0.1:18080

# 增强层靶场：隐藏端点 + 软 404 + 分页 + 隐藏参数
go run ./cmd/r1scan-fixture -addr 127.0.0.1:18081
```

`r1scan-fixture` 在原靶场之上挂了一批**没有链接指向、也不在 sitemap 里**的端点，
名字用真实系统里常见的形状（而不是随手编的 —— 词表爆破测的是扫描器的能力，
不是出题人的幽默感）：

```
/admin/  /admin/users  /admin/settings  /admin/logs
/api/v1/users        （接受 page/role/keyword，其中两个页面上从未出现）
/.env  /config.php.bak  /db/backup.sql  /logs/debug.log
/debug?msg=x  /actuator/env  /private(403)  /app  /list?page=1
```

它同时模拟两种真实站点上很常见的形态：`sitemap.xml` 只声明公开页面；
**其余任何路径返回 200 + 同一个应用外壳**（软 404）。

### 端到端对照

同一个靶场、同样的预算，`--baseline`（纯 rscan 流程）与增强模式的实测差别
（2026-10-02，本机靶场 `r1scan-fixture`）：

```bash
./r1scan.exe "http://127.0.0.1:18081/" --baseline --no-passive --no-live \
    --depth 1 --max-pages 60 --max-requests 6000 --rate 60 --out-dir smoke

./r1scan.exe "http://127.0.0.1:18081/" --no-passive --no-live \
    --depth 1 --max-pages 60 --max-requests 6000 --rate 60 --out-dir smoke --inventory
```

| | baseline | 增强模式 |
| --- | --- | --- |
| 请求数 | 217 | 2231 |
| 页面 | 55 | 62 |
| 注入点 | 131 | 156 |
| 反射型发现 | 18 | 18 |
| DOM 型发现 | 20 | 20 |

**新增层实际挖到的东西**（baseline 一条都看不到）：

```
端点发现   8 条命中        /admin/  /app  /list  /actuator/env
                          /private(403)  + 3 条 admin 下的变体
           另有 6 条新地址  从命中页面正文里零成本挖出来的:
                          /admin/users  /admin/settings  /admin/logs
                          /api/v1/users?page=1  /dashboard  /settings
参数挖掘   3 个接口 / 8 个额外参数
                          /api/v1/users 上确认了 role 与 keyword
                          （页面上只出现过 page）
DOM 专项   24 条静态线索   每条带源、接收点与代码片段
           180 次浏览器访问, 14 条数据流到达接收点, 2 条实际执行
```

**软 404 标定的效果**：1496 个试过的路径里 **1486 个被标定规则滤掉**，
只保留 8 条真发现。不标定的话这里会变成 1486 条"发现" ——
这一条是整层能不能用的分水岭。

**关于 DOM 型发现数没变这件事，要如实说明。** 在这个靶场上，
rscan 引擎自带的 DOM 检测（6 类源 × 24 个接收点 × 浏览器污点追踪）已经把
靶场里 17 条 DOM 用例全部找了出来，而我的这一层找的是同一批 ——
所以最终报告里 DOM 发现数**两边都是 20**，一条没多。

这是好结果的两面：**一面验证了新增层不会引入重复和误报**
（合并去重按 rscan 的口径，重复项被折叠，不是把同一件事报两遍）；
**另一面说明 DOM 这一层在"靶场已经覆盖的写法"上没有增量**。
它的价值在别处，也都是可观测的：

- **24 条静态线索** —— 运行时钩子只能看见页面真的执行到的那一行，
  静态分析看得见惰性加载的分支。这些线索进报告，标明"未验证"；
- **扩展接收点确实生效** —— 报告里出现了 `setAttribute:onerror`、
  `iframe.srcdoc`、`createContextualFragment` 这些接收点，
  它们在 rscan 原有的钩子里是没有单独记账的；
- **真实执行的证据** —— 靶场上确认执行的两条：

```
[critical/confirmed] location.hash -> exec:setTimeout   /dom/timeout#r1xssq7z9k
[critical/confirmed] location.hash -> exec:eval         /dom/eval#r1xssq7z9k
```

用 `--confirm` 时在靶场上观测到的执行证据（来自引擎与新增层的共同结果）：

```
[confirmed/high] location.hash -> innerHTML     /dom#<svg onload=alert(...)></svg>
[confirmed/high] location.hash -> eval          /dom/eval#';alert(...);//
[confirmed/high] location.hash -> Function      /dom/function#';alert(...);//
[confirmed/high] location.hash -> setTimeout    /dom/timeout#';alert(...);//
[confirmed/high] location.hash -> a.href        /dom/anchor#javascript:alert(...)
[confirmed/high] location.hash -> setAttribute:onerror  /dom/setattr#alert(...)
[confirmed/high] postMessage   -> innerHTML     /dom/message
[confirmed/high] window.name   -> innerHTML     /dom/name
[confirmed/high] document.referrer -> innerHTML /dom/referrer
[confirmed/medium] location.hash -> Object.prototype    /dom/protopollute#?__proto__[__rscanPP__]=1
```

一句话总结这次对照：**入口层面的提升是实打实的，DOM 层面是"补线索 + 补接收点"**，
在已经被 rscan 覆盖的写法上不做重复计数。

### 单元测试

```bash
go test ./internal/r1scan/...      # 新增各层
go test ./...                      # 全量（含 rscan 原有测试）
```

覆盖到的关键行为：软 404 标定与抖动归一化、软 404 过滤 catch-all、
递归展开、预算闸门、作用域闸门、扩展名补测、403 线索判定、
参数名合法性、Swagger/GraphQL 提取、路由表与 hash 路由提取、翻页骨架比较、
静态数据流（直接/间接/执行类/URL 类/扩展接收点/远距离拒绝）、
候选构造、钩子脚本完整性。

另有两个需要外部服务的活体测试，没设环境变量时自动跳过：

```bash
# 对正在运行的靶场做一次真实的端点发现
R1_FIXTURE=http://127.0.0.1:18081/ go test ./internal/r1scan/dirbrute/ -run TestLiveFixture -v

# 对靶场的 DOM 用例跑一次浏览器验证
R1_TARGET=http://127.0.0.1:18081/ R1_DOM_PAGE=http://127.0.0.1:18081/dom \
  go test ./internal/r1scan/deepdom/ -run TestLiveDOM -v -count=1
```

### 调试开发时踩到并有结论的坑

写在这里是因为它们都**不报错、只是静默不工作**，下次很容易再踩：

| 现象 | 原因 |
| --- | --- |
| hash 路由一条也收不到 | 用 `TrimPrefix(raw, "!")` 剥前缀，而匹配出来的是 `#!/admin/users` —— `!` 在第二位，前缀剥法对它无效。改成逐个剥掉开头的 `#` 与 `!` |
| 路由表 `/dashboard` 被整条跳过 | 判定写成"有冒号就砍前缀，没冒号就跳过"，于是没冒号的普通路由全部落空 |
| `?page=2` 永远试不出来 | 翻页探测要求地址里**已经**带分页参数，而按钮式翻页的地址里什么参数都没有 |
| 真实的 403 被当成 WAF 拦截丢掉 | 判拦截在软 404 标定之前，而 httpx 的拦截判定只看"403 且页面没标题" |
| 数组字面量 `["a","b"]` 挖不到 | Go 的 RE2 对嵌套重复组（`(?:"x",)+` 这种）的接受度不稳定，同一写法换个上下文就不匹配。退成"抓整对方括号内容再分词" |
| 扫描器把自己的 postMessage 投递报成漏洞 | 投递用的 iframe 的 `srcdoc` 本身就是被监控的接收点。加了一层"自写入抑制" |
| 静态分析漏掉 `el.setAttribute("onerror", location.hash)` | 判定窗口只取了接收点**之前**的文本，而源常常就在接收点的参数里 |



---

## 目录结构

```
cmd/r1scan/                 新命令行入口 + serve (原来那个 cmd/rscan 一字未动)
cmd/r1scan-fixture/         增强层验证靶场 (原来那个 cmd/rscan-testapp 一字未动)
cmd/r1report/               报告汇总小工具, 验证时看结果用
internal/memguard/          内存软上限
internal/r1scan/            全部新增的扫描能力
  r1scan.go                 流程编排: 六个阶段 + 报告合并
  fingerprint.go            技术指纹
  wordlists/                内嵌词表 (目录 / 扩展名 / 参数名 / 产品专属路径)
  dirbrute/                 端点发现: 软 404 标定 + 爆破 + 递归 + 挖掘
  paramine/                 参数挖掘: 九处来源收集 + 反射确认
  deepcrawl/                深度扩张: 翻页 / 前端路由 / 路由表 / JSON 接口
  deepdom/                  DOM 专项: 扩展钩子 + 静态分析 + 浏览器验证
internal/r1ui/              r1scan 自己的图形界面 (与 internal/web 完全分开)
  server.go                 HTTP 服务: 凭据闸门 + SSE 推送
  manager.go                扫描管理 + 资产模型 + 事件流
  ui/                       index.html / app.js / style.css (内嵌, 无需构建)
```

`internal/web`（rscan 的界面）与 rscan 的其余部分都**一个字没改** ——
两套界面各自独立，互不影响。

---

只应当被用于扫描你自己拥有、或已取得书面授权的系统。
