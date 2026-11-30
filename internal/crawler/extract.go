package crawler

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Form 是从页面里解析出的一个表单。
type Form struct {
	Method  string
	Action  string
	Enctype string
	// Fields 保留字段的原始默认值。
	// 这一点很关键: 很多后端会校验字段合法性, 把原值清空再提交往往直接被打回,
	// 结果就是根本拿不到反射, 漏洞被漏掉。
	Fields map[string]string
	Order  []string // 字段顺序, 保证扫描结果可复现

	// 提交控件的计数, 只给 formIsDestructive 用: 能点的提交按钮一共几个、其中几个不是删除类。
	// 按钮的名字不一定进 Fields (删除类按钮的名字不并进默认字段), 所以单看字段看不出来。
	submitTotal  int
	submitBenign int

	// deadDestructive 记"这张表单里有破坏性意图的文字, 但承载它的东西不是能点的提交控件"。
	//
	// 为什么需要它: submitTotal 只数"能点的提交按钮", 而
	//   - 带 disabled 的按钮不计入 (选中行之前批量删除按钮是灰的, 这是最标准的写法);
	//   - <button type=button> / <input type=button|reset> 在 control 里直接 return (单页应用自己用 JS 提交);
	//   - 有的表单一个按钮都没有, 由 <a> 或 div 上的处理器提交。
	// 于是这三类表单的 submitTotal 恒为 0, formIsDestructive 的第二条
	// (submitTotal > 0 && submitBenign == 0) 永远不成立 —— 一张"批量删除"表单因此会被当成良性表单
	// 登记下来, 探测阶段真的往它发 POST, 而报文体里带着表单自己那个有效的 CSRF 令牌。
	// 2026-10-09 实测四种形状全部漏过 (审计见 formguard_deadbtn_test.go)。
	deadDestructive bool
}

// PageInfo 是一个页面提取出的全部可用信息。
type PageInfo struct {
	Links   []string
	Forms   []*Form
	Scripts ScriptRefs

	// DroppedForms 是因为按默认值提交就是删除类操作而没有登记的表单数 (见 formIsDestructive)。
	// 只是个计数, 给覆盖报告 / 诊断用, 这些表单不进 Forms, 也不派生 formaction 变体。
	DroppedForms int

	// ParsedFallback 说明这一页是 html.Parse 报错 (元素嵌套超过 512 层) 后改用限深后备树读出来的,
	// 见 parsefallback.go; FallbackTruncated 说明后备树撞到了节点数上限、后面的字节没读。
	// 只是计数用的旗标, 给覆盖报告 / 诊断看"有多少页走了后备", 不影响抓取。
	ParsedFallback    bool
	FallbackTruncated bool
}

// 从内联脚本里捞路径。SPA 的接口地址通常只出现在 JS 里, 不抓就整块漏掉。
// 刻意收得很紧: 必须以单斜杠开头, 不含空格和引号, 长度受限。
var jsPathRe = regexp.MustCompile(`["'](/[A-Za-z0-9_\-./]{1,160}(?:\?[A-Za-z0-9_\-.=&%]{0,120})?)["']`)

// attr 读取节点属性, 属性名不区分大小写。
func attr(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

// textOf 返回节点的纯文本内容。
func textOf(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

// resolve 把可能是相对路径的 href 解析成绝对 URL。
func resolve(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" {
		return ""
	}
	// 浏览器在解析前会删掉地址里所有的 Tab / 换行 / 回车 (不是换成空格); Go 的 url.Parse 碰到它们直接报错,
	// 整条链接就丢了。要在下面认协议之前删: "java<换行>script:" 删完是 javascript:, 照样被挡。
	if href = stripURLWhitespace(href); href == "" {
		return ""
	}
	low := strings.ToLower(href)
	// 非 HTTP 协议一律丢弃, 其中 javascript: 和 data: 尤其不能去"访问"
	for _, p := range []string{"javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "file:"} {
		if strings.HasPrefix(low, p) {
			return ""
		}
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(u)
	if abs.Scheme != "http" && abs.Scheme != "https" {
		return ""
	}
	return normalizeURL(abs.String())
}

// defaultValueFor 给空字段填一个合乎类型的值, 尽量让请求通过后端校验。
func defaultValueFor(inputType, name string) string {
	t := strings.ToLower(inputType)
	n := strings.ToLower(name)
	switch t {
	case "email":
		return "scanner@example.com"
	case "url":
		return "https://example.com/"
	case "number", "range":
		return "1"
	case "tel":
		return "13800000000"
	case "date":
		return "2024-01-01"
	case "datetime-local":
		return "2024-01-01T00:00"
	case "time":
		return "12:00"
	case "month":
		return "2024-01"
	case "week":
		return "2024-W01"
	case "color":
		return "#336699"
	case "checkbox", "radio":
		return "on"
	case "password":
		return "Scanner#2024"
	}
	switch {
	case strings.Contains(n, "email"):
		return "scanner@example.com"
	case strings.Contains(n, "phone") || strings.Contains(n, "mobile"):
		return "13800000000"
	case strings.Contains(n, "url") || strings.Contains(n, "link"):
		return "https://example.com/"
	case strings.Contains(n, "age") || strings.Contains(n, "count") || strings.Contains(n, "num"):
		return "1"
	}
	return "rscan"
}

// add 记录一个表单字段, 保持首次出现的顺序。
func (f *Form) add(name, val string) {
	if _, dup := f.Fields[name]; !dup {
		f.Order = append(f.Order, name)
	}
	f.Fields[name] = val
}

// optionValue 取一个选项会提交的值: value 属性非空就用它, 否则用选项的文字 (去空白), 都没有返回空串。
// 这是改动前 firstOption 的口径, 一字不改 —— 包括 value="" 的占位项 ("请选择国家") 取它的文字。
func optionValue(x *html.Node) string {
	if v, ok := attr(x, "value"); ok && v != "" {
		return v
	}
	return strings.TrimSpace(textOf(x))
}

// selectDefault 取下拉框的默认值。
//
// 没有带 selected 的选项时, 和改动前完全一样: 第一个有内容的选项 (占位项也算, 不跳过)。
// 不跳过占位项是有意的: 占位项后面常是一个删除选项 (bulk_action 的 "请选择 / 删除 / 归档"),
// 跳过它会让没有动作字段名的下拉框默认变成 delete, 而破坏性表单的判定只看动作字段名, 拦不住。
//
// 带 selected 的选项才改变默认值 (浏览器真的会提交它, 校验下拉框的后端靠它放行), 但有两个例外, 都退回第一个选项:
// 它的 value 属性明写成空串 (浏览器提交的是空值, 探针没法用), 或它的值 / 文字是删除类词 (绝不让 selected 把默认值变成删除)。
func selectDefault(sel *html.Node) string {
	first, picked := "", ""
	var walk func(*html.Node) bool
	walk = func(x *html.Node) bool {
		if x.Type == html.ElementNode && strings.EqualFold(x.Data, "option") {
			v := optionValue(x)
			if v != "" {
				if first == "" {
					first = v
				}
				if _, isSel := attr(x, "selected"); isSel && picked == "" {
					if raw, has := attr(x, "value"); (!has || raw != "") && !destructiveText(v) && !destructiveText(textOf(x)) {
						picked = v
					}
				}
			}
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			if walk(c) {
				return true
			}
		}
		return false
	}
	walk(sel)
	switch {
	case picked != "":
		return picked
	case first != "":
		return first
	}
	return "rscan"
}

// formBuilder 把控件一个个并进 Form。
type formBuilder struct {
	f      *Form
	chosen map[string]bool // 单选 / 复选组: 名字 -> 已经选定的值是不是带 checked 的
	extra  bool            // 正在并"补"的控件 (form= / 解析器指针): 只补缺的名字, 且受 maxFieldsPerForm 限制
	// pointer 是正在并解析器 form 指针归过来的控件。它们的提交按钮单独计数 (ptrTotal / ptrBenign), 等并完再按下面的规则合进 Form:
	// 表单自己 (后代 / form=) 已经有提交按钮时, 只按自己的算, 落在别处的良性按钮不能把它救回来 —— 唯一的提交是 Delete 的表单,
	// 后面某个 div 里的 Search 按钮不该让它被探测 (外面的删除类按钮不改变结论: 自己已经有提交时 total 本来就大于 0)。
	// 表单自己一个提交都没有时 (表格布局, 按钮全被指针归来), 这些按钮就是它的按钮, 照常计。
	pointer             bool
	ptrTotal, ptrBenign int
}

// full 判断补进来的控件该不该跳过: 名字已经有了, 或者字段数到了上限。
func (b *formBuilder) full(name string) bool {
	if !b.extra {
		return false
	}
	_, has := b.f.Fields[name]
	return has || len(b.f.Fields) >= maxFieldsPerForm
}

// set 记一个字段。
func (b *formBuilder) set(name, val string) {
	if b.full(name) {
		return
	}
	b.f.add(name, val)
}

// choice 记一个单选 / 复选。浏览器只提交选中的; 我们仍然把整组的名字登记成字段 (不让它们从探测里消失)。
// 默认值: 有带 checked 的取第一个 checked 的; 都没有 checked 就和改动前一样, 同名的后一个覆盖前一个 (取组里最后一个) ——
// 不去改"没人选中时默认哪个", 否则 [删除, 保留] 这种组的默认会从 保留 翻成 删除。
// 带 checked 但值是删除类词的不算选中 (同 selectDefault, 绝不让显式标记把默认值变成删除), 按没选处理。
func (b *formBuilder) choice(x *html.Node, name, val string) {
	_, checked := attr(x, "checked")
	if checked && destructiveText(val) {
		checked = false
	}
	if done := b.chosen[name]; done {
		return
	}
	if b.full(name) {
		return
	}
	if b.chosen == nil {
		b.chosen = map[string]bool{}
	}
	b.chosen[name] = checked
	b.f.add(name, val)
}

// submit 记一个提交控件。浏览器只会带上被点的那一个按钮, 所以:
//   - 删除类的按钮 (Delete / 删除 / Sign out ……) 的名字和取值不并进默认字段 ——
//     以前 Save + Delete 两个具名按钮的表单, 同名字段取最后一个, 发出去的就是 delete;
//   - 其余按钮照旧登记名字 (名字本身是服务端会读的参数), 同名时第一个胜出;
//   - 能点的按钮 (没有 disabled) 才计入 submitTotal / submitBenign。
func (b *formBuilder) submit(x *html.Node, name string) {
	bad := destructiveText(submitLabel(x, name))
	if _, disabled := attr(x, "disabled"); !disabled {
		total, benign := &b.f.submitTotal, &b.f.submitBenign
		if b.pointer {
			total, benign = &b.ptrTotal, &b.ptrBenign
		}
		*total++
		if !bad {
			*benign++
		}
	} else if bad {
		// 灰着的删除按钮: 不计入 submitTotal (它点不动), 但它说明了这张表单是干什么的。
		// 不记下来的话, "选中行之前按钮是灰的"这种最标准的批量删除写法就会被当成良性表单。
		b.f.deadDestructive = true
	}
	if name == "" || bad {
		return
	}
	if _, has := b.f.Fields[name]; has {
		return
	}
	val, _ := attr(x, "value")
	if val == "" {
		if strings.EqualFold(x.Data, "button") {
			val = "rscan"
		} else {
			t, _ := attr(x, "type")
			val = defaultValueFor(t, name)
		}
	}
	b.set(name, val)
}

// control 把一个 input / textarea / select / button 并进表单。
func (b *formBuilder) control(x *html.Node) {
	name, _ := attr(x, "name")
	switch strings.ToLower(x.Data) {
	case "input":
		t, _ := attr(x, "type")
		kind := strings.ToLower(strings.TrimSpace(t))
		switch kind {
		case "button", "reset":
			// 这两种不提交, 名字不是服务端会读的参数。
			// 但文字仍然说明这张表单是干什么的: <input type=button value="Delete selected">
			// 配上 JS 自己提交, 是单页应用里批量删除的常见写法。
			if destructiveText(submitLabel(x, name)) {
				b.f.deadDestructive = true
			}
			return
		case "submit", "image":
			b.submit(x, name)
			return
		case "file":
			// 文件上传字段不做注入, 语义不同且容易把业务数据写脏
			return
		}
		if name == "" {
			return
		}
		val, _ := attr(x, "value")
		if val == "" {
			val = defaultValueFor(t, name)
		}
		if kind == "checkbox" || kind == "radio" {
			b.choice(x, name, val)
		} else {
			b.set(name, val)
		}
	case "textarea":
		if name != "" {
			val := textOf(x)
			if strings.TrimSpace(val) == "" {
				val = "rscan"
			}
			b.set(name, val)
		}
	case "select":
		if name != "" {
			b.set(name, selectDefault(x))
		}
	case "button":
		t, _ := attr(x, "type")
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "button", "reset":
			// 同上: <button type=button>Delete selected</button> + JS 提交, 是单页应用最常见的形状。
			if destructiveText(submitLabel(x, name)) {
				b.f.deadDestructive = true
			}
			return
		}
		b.submit(x, name)
	}
}

// parseForm 把一个 form 节点解析成 Form。
//
// docURL 是页面自己的地址 (响应地址, <base href> 改写之前): 空 action 按规范提交到文档自己的地址,
// 不是 <base> 指向的地方。非空的 action 才相对 base 解析。
// own 是整页的控件归属索引 (可以为 nil), 用来排除"通过 form= 归了别的表单"的后代控件,
// 并补上写在表单外面、但归它的控件, 见 formown.go。
func parseForm(docURL, base *url.URL, n *html.Node, own *formOwn) *Form {
	f := &Form{Method: "GET", Fields: map[string]string{}}
	if v, ok := attr(n, "method"); ok && strings.EqualFold(strings.TrimSpace(v), "post") {
		f.Method = "POST"
	}
	action, _ := attr(n, "action")
	f.Action = resolve(base, action)
	if f.Action == "" {
		// action 为空表示提交到当前页面
		f.Action = normalizeURL(docURL.String())
	}
	if v, ok := attr(n, "enctype"); ok {
		f.Enctype = strings.ToLower(strings.TrimSpace(v))
	}

	b := &formBuilder{f: f}
	var walk func(*html.Node)
	walk = func(x *html.Node) {
		if x.Type == html.ElementNode && isControlTag(strings.ToLower(x.Data)) && !own.foreign(x, n) {
			b.control(x)
		}
		// 一个提交控件都没有的表单只能由 JS 提交, 这时"它是干什么的"只写在看着能点的东西上
		// (<a class=btn-danger>Delete selected</a>, <div role=button>清空</div>)。
		// 这里只采证据, 要不要据此丢弃由 formIsDestructive 判 (且只在 submitTotal == 0 时才作数),
		// 所以带着能点提交按钮的表单行为一个字都不变。
		if x.Type == html.ElementNode && !f.deadDestructive && destructiveText(deadClickLabel(x)) {
			f.deadDestructive = true
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)

	// 写在表单外面但归它的控件: form=ID 指过来的, 以及解析器 form 指针归过来的 (表格布局)。只补, 不改已有字段。
	b.extra = true
	for _, x := range own.attached(n) {
		b.control(x)
	}
	b.pointer = true
	for _, x := range own.pointerControls(n) {
		b.control(x)
	}
	if f.submitTotal == 0 {
		f.submitTotal, f.submitBenign = b.ptrTotal, b.ptrBenign
	}
	return f
}

// Extract 解析一个页面, 提取出可继续抓取的链接和全部表单。
func Extract(base *url.URL, body []byte) *PageInfo {
	// html.Parse 对"同时打开的元素超过 512 层"直接报错放弃整页, 原来这里返回空结果 —— 整页的链接 / 表单 / 脚本
	// 静默归零。改成退到限深后备树 (parsefallback.go) 照样读; 能正常解析的页面不走后备, 行为一个字节都不变。
	doc, fallback, truncated := parseDoc(body)
	info := &PageInfo{ParsedFallback: fallback, FallbackTruncated: truncated}
	// noscript / 注释 / noframes / iframe 回退内容 / srcdoc 重新解析出来的子文档也可能触发后备或被截断,
	// 旗标并进页面级的结果 (只升不降), 否则这些页面在"走了后备"的计数里是隐形的。
	noteFallback := func(fb, tr bool) {
		info.ParsedFallback = info.ParsedFallback || fb
		info.FallbackTruncated = info.FallbackTruncated || tr
	}
	// 空 action 的表单提交到页面自己, 不是 <base> 指向的地方: 在 <base href> 改写 base 之前记下页面地址。
	docURL := base
	seen := map[string]bool{}
	// accept 把原始取值解析成绝对地址, 不要的 (解析失败、已经有了、静态资源) 返回空串。
	accept := func(raw string) string {
		// 没渲染的模板占位符 ({{id}}、${link}、undefined ……) 不是地址, 见 looksPlaceholder。
		// 只在这里挡, 不进共用的 resolve: 表单 action、脚本 src 的口径不动。
		if looksPlaceholder(raw) {
			return ""
		}
		abs := resolve(base, raw)
		if abs == "" || seen[abs] {
			return ""
		}
		// 样式表、图标、字体、图片、pdf/zip 这类静态资源不是页面:
		// 抓回来没有可读的东西, 还会把 ?v=3 这种缓存戳登记成注入点。
		// 在这里统一拦, a/iframe/内联脚本/data-* 各个来源就不用各挡各的。
		// 只拦"静态后缀且没有真参数"的: 带真参数的 (/img/photo.jpg?w=100、/files/report.pdf?dl=1)
		// 背后可能是动态处理器, 改动之前抓、参数也测, 不能丢, 见 inertAssetPath。
		if inertAssetPath(abs) {
			return ""
		}
		return abs
	}
	addLink := func(raw string) {
		if abs := accept(raw); abs != "" {
			seen[abs] = true
			info.Links = append(info.Links, abs)
		}
	}
	// 按名字后缀认出来的 data-* 地址 (data-source-url 之类) 先攒着,
	// 走完全页再统一入账 —— 见 dataURLExtraCap。
	var extraData []string
	// 不带 data- 前缀的自定义地址属性 (requesturl、_src ……) 单独攒, 入账时排在 data-* 后面,
	// 共用同一个名额 dataURLExtraCap: data-* 候选先按原来的口径用名额, 自定义属性只补剩下的 ——
	// 既没有新的每页上限, 也不会因为文档里自定义属性排在前面就把原来能入账的 data-* 地址挤出去。
	var extraCustom []string
	// 页面里 noframes / noembed / iframe 回退内容 / srcdoc 这几种"原始文本里的标记"最多重新解析几段,
	// 见 maxRawTextDocs。
	rawDocs := 0

	// <base href> 会改变整页相对链接的解析基准, 必须先扫一遍再走正文。
	//
	// 漏掉它的后果不是少几条链接, 而是整页的相对链接全部算错位置 ——
	// 那比不抓还糟, 因为算出来的地址看着像模像样, 实际指向不存在的页面。
	if b := findBase(doc); b != "" {
		if abs, err := base.Parse(b); err == nil {
			base = abs
		}
	}

	var own *formOwn
	// depth 只用来限制 noscript 和注释的嵌套重解析, 正常的 DOM 递归不受它约束。
	comments := 0
	var walk func(n *html.Node, depth int)
	walk = func(n *html.Node, depth int) {
		// 被注释掉的标记。上线前临时关掉的后台链接、旧版导航、
		// 条件注释里给老 IE 的脚本 —— 指向的地址往往还活着,
		// 而页面上再没有第二处提到过。解析器把注释整段当文本,
		// 不重新解析一个字都看不见。
		if n.Type == html.CommentNode && depth < noscriptDepthCap && comments < commentBudget {
			if doc, fb, tr := commentDoc(n.Data); doc != nil {
				comments++
				noteFallback(fb, tr)
				walk(doc, depth+1)
			}
		}
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "a", "area":
				if v, ok := attr(n, "href"); ok {
					addLink(v)
				}
			case "iframe", "frame":
				if v, ok := attr(n, "src"); ok {
					addLink(v)
				}
				// iframe 的回退内容和 srcdoc (整段内嵌的 HTML 文档) 里的链接 / 表单, 见 rawTextDoc。
				if strings.EqualFold(n.Data, "iframe") && depth < noscriptDepthCap {
					if sd, ok := attr(n, "srcdoc"); ok && rawDocs < maxRawTextDocs {
						if doc, fb, tr := rawTextDoc(sd); doc != nil {
							rawDocs++
							noteFallback(fb, tr)
							walk(doc, depth+1)
						}
					}
					if rawDocs < maxRawTextDocs {
						if doc, fb, tr := rawTextDoc(textOf(n)); doc != nil {
							rawDocs++
							noteFallback(fb, tr)
							walk(doc, depth+1)
						}
					}
				}
			case "noframes", "noembed":
				// 和 noscript 一样: 解析器把内容当纯文本收着, 里面的链接要重新解析才看得见。
				if depth < noscriptDepthCap && rawDocs < maxRawTextDocs {
					if doc, fb, tr := rawTextDoc(textOf(n)); doc != nil {
						rawDocs++
						noteFallback(fb, tr)
						walk(doc, depth+1)
					}
				}
			case "link":
				// <link> 是块被整个漏掉的面。最值钱的是 hreflang:
				// 实测 某零售站 首页挂着 85 条, 指向四十多个区域子域
				// (ae/ar/au/eu/tn/ma/il...), 每个都是一整套应用。
				// 区域站的版本常常不一致, 落后一个补丁就是机会。
				// canonical、next/prev 同样值得跟。
				// 但 stylesheet/icon/字体预加载这类 rel 指向的是资源而不是页面,
				// 地址也确实是静态文件 (静态后缀、没有真参数) 才不跟, 见 inertLink;
				// 动态的样式表端点 (css.php?theme=)、hreflang/canonical/next/amphtml/manifest 等一律照旧。
				if v, ok := attr(n, "href"); ok && !inertLink(n, v) {
					addLink(v)
				}
			case "object":
				if v, ok := attr(n, "data"); ok {
					addLink(v)
				}
			case "embed":
				if v, ok := attr(n, "src"); ok {
					addLink(v)
				}
			case "meta":
				// <meta http-equiv=refresh content="0;url=..."> 是跳转目标,
				// 前端做的跳转在服务端日志里看不到, 爬虫不跟就整条路断掉。
				if eq, ok := attr(n, "http-equiv"); ok && strings.EqualFold(eq, "refresh") {
					if c, ok := attr(n, "content"); ok {
						if u := refreshURL(c); u != "" {
							addLink(u)
						}
					}
				}
			case "form":
				if own == nil {
					own = newFormOwn(doc, body) // 页面上有表单才建, 没表单的页面不花这一遍
				}
				extractForm(info, docURL, base, n, own)
			case "noscript":
				// noscript 的内容被解析成纯文本了, 里面的链接要重新解析才看得见。
				if depth >= noscriptDepthCap {
					break
				}
				if doc, fb, tr := noscriptDoc(textOf(n)); doc != nil {
					noteFallback(fb, tr)
					walk(doc, depth+1)
				}
			case "script":
				if src, ok := attr(n, "src"); ok {
					if abs := resolve(base, src); abs != "" {
						info.Scripts.External = append(info.Scripts.External, abs)
					}
					break
				}
				// 内联脚本: 既捞接口地址, 也留着待会儿挖参数名。
				// SPA 的接口和参数常常只存在于 JS 里, 不从这里捞就会整块漏掉。
				body := textOf(n)
				if strings.TrimSpace(body) != "" {
					info.Scripts.Inline = append(info.Scripts.Inline, body)
				}
				for _, m := range jsPathRe.FindAllStringSubmatch(body, 200) {
					addLink(m[1])
				}
			}
			// data-* 里的地址。前端驱动的导航普遍把目标写在这儿,
			// 点击才跳转, 页面上根本没有 a 标签 —— 实测 某科研站 和
			// 某零售站 首页各有十五六个。
			//
			// 那九个老名字 (data-url、data-href、data-src ……) 照旧收, 不管在什么标签上:
			// img/video 上的 data-src 大多是静态图片, 由 addLink 里的静态后缀过滤挡掉;
			// 但动态的 (缩略图代理、photo.php?id=) 是有参数的真实端点, 改动之前抓、
			// 参数也测, 不能因为"它在 img 上"就整类丢掉 —— 那是覆盖面变小。
			//
			// 新加的"名字后缀"这条来源 (data-*-url) 是改动之前没有的, 才排除媒体标签:
			// 那里 data-image-url 之类基本是资源, 收进来只会挤占名额。
			media := mediaTag(n.Data)
			for _, a := range n.Attr {
				if dataURLAttr(a.Key) && looksLikePath(a.Val) {
					addLink(a.Val)
				} else if !media && len(extraData) < dataURLExtraScanCap && dataURLExtraAttr(a.Key) && looksLikePath(a.Val) {
					extraData = append(extraData, a.Val)
				} else if !media && len(extraCustom) < dataURLExtraScanCap && customURLAttr(a.Key) && looksLikePath(a.Val) && !hasStaticSuffix(a.Val) && !customValueHasVerb(a.Val) {
					// 不带 data- 前缀的自定义地址属性: 某门户首页广告位的 requesturl、懒加载 iframe 的 _src。
					// 取值是静态文件 (某门户那 58 个 _url=….js 数据源) 的不要, 和 data-* 那一档同样排除媒体标签。
					extraCustom = append(extraCustom, a.Val)
				}
				// 内联事件处理器里的跳转目标。前端驱动的导航常常整页
				// 一个 a 标签都没有, 地址只写在 onclick 里。
				if eventHandlerAttr(a.Key) {
					for _, p := range handlerPaths(a.Val) {
						addLink(p)
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, depth)
		}
	}
	walk(doc, 0)

	// 名字后缀认出来的 data-* 地址最后入账, 而且只收真正新的那几条:
	// 页面上别处已经有的端点 (哪怕参数值不同) 不占名额, 名额用完就停。
	// 按端点签名去重和 collect 的口径一致 —— 同一个端点多一个实例不是新入口。
	// 自定义属性 (extraCustom) 排在 data-* 后面、共用同一份名额。
	var sigs map[string]bool // 第一个真正的新候选出现时才建, 埋点副本占多数的页面用不上
	added := 0
	for _, list := range [][]string{extraData, extraCustom} {
		for _, raw := range list {
			if added >= dataURLExtraCap {
				break
			}
			abs := accept(raw)
			if abs == "" {
				continue
			}
			if sigs == nil {
				// 只拿前 dataURLExtraDedupeLinks 条链接算签名, 超大页面上的开销才有上限。
				window := info.Links
				if len(window) > dataURLExtraDedupeLinks {
					window = window[:dataURLExtraDedupeLinks]
				}
				sigs = make(map[string]bool, len(window)+dataURLExtraCap)
				for _, l := range window {
					sigs[linkSignature(l)] = true
				}
			}
			if sig := linkSignature(abs); !sigs[sig] {
				sigs[sig] = true
				seen[abs] = true
				info.Links = append(info.Links, abs)
				added++
			}
		}
	}
	return info
}

// findBase 取出 <base href>, 没有就返回空串。
func findBase(doc *html.Node) string {
	var found string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if found != "" {
			return
		}
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "base") {
			if v, ok := attr(n, "href"); ok && strings.TrimSpace(v) != "" {
				found = v
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return found
}

// refreshRe 从 meta refresh 的 content 里取出地址。
var refreshRe = regexp.MustCompile(`(?i)url\s*=\s*['"]?([^'";]+)`)

// refreshURL 解析 <meta http-equiv=refresh> 的跳转目标。
func refreshURL(content string) string {
	m := refreshRe.FindStringSubmatch(content)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// dataURLAttr 判断这个 data-* 属性名看起来是不是装地址的。
//
// 只认几个明确的名字, 不是所有 data-* 都收 —— 页面上 data-id、data-index
// 这类到处都是, 全收进来会把抓取队列灌满垃圾。
func dataURLAttr(key string) bool {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "data-") {
		return false
	}
	switch strings.TrimPrefix(k, "data-") {
	case "href", "url", "src", "link", "target-url", "action", "endpoint", "path", "route":
		return true
	}
	return false
}

// dataURLExtraNames 是名字后缀白名单: data-<任意>-url 这种形状。
//
// 真实页面上装地址的 data-* 远不止 dataURLAttr 那九个:
// gov.uk 的 data-source-url=/api/search/autocomplete.json、
// data-ga4-search-url=/search/all, 某零售站的 data-cmp-config-cart-url,
// 都是应用自己的接口, 页面上没有别的地方提到过。
// 只认"以 -url/-uri/-endpoint/-api/-href 收尾"的名字 (光秃秃的 data-uri、
// data-api 也算), 不做子串匹配 —— data-userinfourl、data-lightboxsrc
// 这种拼在一起的名字形态不明, 不收。
// 后缀之前的名字部分还要过允许名单: 每个词都得是认得的只读/导航词才收 (见 dataURLExtraAttr 和 dataURLNameAllow),
// 认不出的词 (data-poweroff-url、data-refund-url ……) 整条跳过 —— 这条来源是改动之前没有的一类请求,
// 不认识的名字宁可不发。
// 框架属性 (hx-get、ng-href、data-xxx-url-value 之类) 和 {占位符} 模板
// 不在这条规则里, 后者还会被 looksLikePath 挡掉。
var dataURLExtraNames = []string{"url", "uri", "endpoint", "api", "href"}

// dataURLExtraCap 是单个页面里按名字后缀认出来的 data-* 地址最多新增几条。
//
// 实测 门户 首页 data-nlog-target-url 有 116 个、data-ie-url 有 40 个,
// 几乎全是 <a href> 的埋点副本, 去重之后一条不剩 —— 但不能指望每个页面
// 都这么"好心", 所以再加一道硬上限。取 8: 真实页面上有用的这类端点
// 每页也就 1~3 条, 8 留够余量, 又不至于让一个页面就把抓取队列撑开。
// 只数"真正新增"的, 页面上别处已有的地址不占名额。
const dataURLExtraCap = 8

// dataURLExtraScanCap 是攒候选时最多留几个。
//
// 只用来保护内存: 候选里大半会因为和别处重复而被丢掉, 所以比入账名额宽得多
// (门户 那 156 个埋点属性也装得下), 但绝不能随页面大小无限涨。
const dataURLExtraScanCap = 256

// dataURLExtraDedupeLinks 是按端点签名去重时, 最多拿页面上前几条链接来比。
//
// 端点签名要解析两遍 URL、再排一遍参数名, 逐条链接都算的话, 十几万条链接的页面上
// 只要冒出一个真正新的候选, Extract 的瞬时分配就翻倍 (实测 12 万条 <a>: 134 MB -> 248 MB)。
// 埋点副本紧挨着自己的 <a>, 真正的导航链接一页也很少超过几千条, 取 5000 足够;
// 窗口之外的链接照样参与"完全相同的地址"去重 (seen), 只是不再参与"同端点不同参数值"这一层。
// 最坏情况是一个超大页面里多放进来几条同端点的候选: 最多 dataURLExtraCap 条,
// 到了 collect 每个端点还有 maxPagesPerEndpoint 的实例上限兜底, 不会丢任何链接。
const dataURLExtraDedupeLinks = 5000

// dataURLExtraAttr 判断这个 data-* 属性名是不是"以地址类词收尾"。
// 已经在 dataURLAttr 里的名字不算, 那批照旧走原路径。
//
// 名字要过两道闸, 见 extractmore.go:
//
//	主闸  允许名单 (readOnlyDataName): 名字去掉后缀之后, 每个词都得是认得的只读/导航词
//	      (search、source、autocomplete、list、detail、cart ……), 有一个陌生词就整条跳过。
//	      原来的黑名单永远列不完 (data-poweroff-url、data-refund-url、data-rollback-url ……
//	      改动之前一个 GET 都不发, 名字黑名单版本却全发了), 所以改成"认得才收"。
//	次闸  原来的破坏性/动作/资源类判定 (skippedDataName): data-logoff-url、data-remove-url、
//	      data-image-url、data-cdn-url 这类, 留作补充。
//
// 这道闸在攒候选之前, 被挡的属性既不占入账名额, 也不占攒候选的位置。
func dataURLExtraAttr(key string) bool {
	return dataURLExtraAttrWith(key, readOnlyDataName)
}

// dataURLExtraAttrWith 是 dataURLExtraAttr 的本体, 主闸 (名字词表判定) 由调用方给。
// 生产代码永远传 readOnlyDataName; 测试传一个"什么都放行"的假主闸, 用来验证次闸自己还拦得住,
// 不用去改全局的允许名单。
func dataURLExtraAttrWith(key string, stemAllowed func(stem string) bool) bool {
	k := strings.ToLower(key)
	if !strings.HasPrefix(k, "data-") || dataURLAttr(k) {
		return false
	}
	name := strings.TrimPrefix(k, "data-")
	// 先看后缀, 命中了才过名字闸: 绝大多数 data-* (data-id、data-index、data-testid ...)
	// 根本不可能是地址, 没必要为它们每个都拆一遍词 —— 次闸每次都要分配一个切片,
	// 放在前面会让每个页面的每个 data-* 属性白白多付一份开销。
	for _, w := range dataURLExtraNames {
		if name == w {
			return !skippedDataName(k) // 光秃秃的 data-uri / data-api: 名字里没有词可挑
		}
		if strings.HasSuffix(name, "-"+w) {
			return stemAllowed(name[:len(name)-len(w)-1]) && !skippedDataName(k)
		}
	}
	return false
}

// linkSignature 是一个链接的端点签名, 口径和 collect 里去重用的那个一样。
func linkSignature(abs string) string {
	return endpointSignature("GET", abs, queryNamesOf(abs))
}

// looksLikePath 粗筛一下取值, 免得把 JSON、模板占位符当成地址。
//
// data-* 里什么都可能塞: JSON 串、模板变量、纯文本。
// 不筛的话抓取队列会被垃圾灌满, 真正的链接反而挤不进去。
func looksLikePath(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 512 {
		return false
	}
	// 模板占位符和 JSON 一律不要
	if strings.ContainsAny(v, "{}<>\n\t ") || strings.HasPrefix(v, "[") {
		return false
	}
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, "http://") ||
		strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "./") ||
		strings.HasPrefix(v, "../")
}
