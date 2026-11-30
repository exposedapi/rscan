// Package model 定义扫描器各层之间流转的公共数据结构。
package model

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ParamLocation 描述一个可注入参数在请求中的位置。
type ParamLocation string

const (
	LocQuery    ParamLocation = "query"     // URL 查询参数
	LocForm     ParamLocation = "form"      // application/x-www-form-urlencoded 表单体
	LocJSON     ParamLocation = "json"      // JSON 请求体中的某个字段
	LocMulti    ParamLocation = "multipart" // multipart/form-data 字段
	LocHeader   ParamLocation = "header"    // 请求头
	LocCookie   ParamLocation = "cookie"    // Cookie
	LocPath     ParamLocation = "path"      // URL 路径片段
	LocFragment ParamLocation = "fragment"  // URL 片段(#后), 仅 DOM XSS 有意义
	// LocBrowser 是不在 URL 上的浏览器端输入源: window.name、document.referrer、
	// postMessage、localStorage、cookie。
	//
	// 不能把它们混进 fragment。报告里写着"参数 localStorage (fragment)"是自相矛盾的,
	// 拿去提赏金报告, 评审第一眼就会怀疑这份报告有没有搞清楚状况。
	// 这几种源的可控程度也各不相同, 分开标了才说得清。
	LocBrowser ParamLocation = "browser"
)

// BodyKind 描述请求体的编码方式。
type BodyKind string

const (
	BodyNone      BodyKind = ""
	BodyForm      BodyKind = "form"
	BodyJSON      BodyKind = "json"
	BodyMultipart BodyKind = "multipart"
	BodyRaw       BodyKind = "raw"
)

// Request 是一个可重放的 HTTP 请求描述。
// 它刻意做成值语义, 方便在各 worker 间安全复制。
type Request struct {
	Method   string
	URL      string
	Headers  http.Header
	BodyKind BodyKind
	// Form/Multipart 用 Params; JSON 用 JSONBody; Raw 用 RawBody
	Params   map[string][]string
	JSONBody string
	RawBody  []byte
}

// Clone 返回一个深拷贝, 修改副本不会影响原请求。
func (r *Request) Clone() *Request {
	c := &Request{
		Method:   r.Method,
		URL:      r.URL,
		BodyKind: r.BodyKind,
		JSONBody: r.JSONBody,
	}
	if r.Headers != nil {
		c.Headers = r.Headers.Clone()
	}
	if r.Params != nil {
		c.Params = make(map[string][]string, len(r.Params))
		for k, v := range r.Params {
			c.Params[k] = append([]string(nil), v...)
		}
	}
	if r.RawBody != nil {
		c.RawBody = append([]byte(nil), r.RawBody...)
	}
	return c
}

// InjectionPoint 是一个确定的注入位置: 某个请求的某个参数。
type InjectionPoint struct {
	Base     *Request      // 承载该参数的基准请求
	Location ParamLocation // 参数位置
	Name     string        // 参数名; LocJSON 时为 JSON 路径, 如 user.profile.bio
	Original string        // 参数原始值, 用于保持业务语义
}

// ID 返回该注入点的稳定标识, 用于去重和报告关联。
func (p *InjectionPoint) ID() string {
	return fmt.Sprintf("%s %s %s:%s", p.Base.Method, stripQuery(p.Base.URL), p.Location, p.Name)
}

func stripQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

// Context 是 canary 在响应中落点的语法上下文。
// 它决定了需要什么样的逃逸序列才能让 payload 真正执行。
type Context string

const (
	CtxUnknown      Context = "unknown"
	CtxHTMLText     Context = "html_text"       // <div>HERE</div>
	CtxHTMLComment  Context = "html_comment"    // <!-- HERE -->
	CtxAttrDouble   Context = "attr_double"     // <a x="HERE">
	CtxAttrSingle   Context = "attr_single"     // <a x='HERE'>
	CtxAttrUnquoted Context = "attr_unquoted"   // <a x=HERE>
	CtxAttrName     Context = "attr_name"       // <a HERE="1">
	CtxTagName      Context = "tag_name"        // <HERE>
	CtxURLAttr      Context = "url_attr"        // <a href="HERE"> 可用 javascript: 伪协议
	CtxEventHandler Context = "event_handler"   // <a onclick="HERE"> 已在 JS 执行上下文中
	CtxScriptString Context = "script_string"   // <script> var a="HERE" </script>
	CtxScriptTmpl   Context = "script_template" // <script> var a=`HERE` </script>
	// CtxScriptRegex 是正则字面量内部: <script> s.replace(/HERE/g,"") </script>
	//
	// 必须和裸代码区分开。落在这里的内容是正则源码, 不是语句 ——
	// 直接写 ;alert(1); 只会变成正则的一部分, 得先用斜杠把正则闭合掉。
	// 混作一谈会报出一批打不通的"高危"。
	CtxScriptRegex   Context = "script_regex"
	CtxScriptBlock   Context = "script_block"   // <script> HERE </script> 裸 JS 上下文
	CtxScriptComment Context = "script_comment" // <script> // HERE </script>
	// CtxScriptData 是非 JavaScript 类型的 script 块: <script type="application/json">HERE</script>。
	//
	// 浏览器不执行这种块, 它只是一份随页面带下来的数据。把它当 JS 解析会连错两步:
	// 块里没有真正的引号时状态机一路停在裸代码态, 随后 JSON 里 https:// 的双斜杠
	// 被当成行注释开头 —— 整块(常常是几十 KB 的一行)于是都被判成 script_comment,
	// 报出一批建议用 */ 闭合注释的高危, 而那里根本没有注释, 代码也不会执行。
	// 实测 offer.cyberghostvpn.com 的 <script id="serverApp-state" type="application/json">
	// 一次就这样误报了 29 处。
	//
	// 这里唯一的出路和其他原文区一样: 先用 </script> 把块闭合掉。
	CtxScriptData Context = "script_data"
	CtxStyleBlock Context = "style_block" // <style> HERE </style>
	CtxRCDATA     Context = "rcdata"      // <textarea>/<title> 内, 需闭合标签才能逃逸
)

// Reflection 记录 canary 的一次落点。
type Reflection struct {
	Context   Context
	Offset    int    // 在响应体中的字节偏移
	TagName   string // 所处标签名, 如 div/script/a
	AttrName  string // 所处属性名, 仅属性类上下文有效
	Quote     byte   // 所处属性的引号类型: 双引号、单引号, 0 表示无引号
	Snippet   string // 落点周围的原文片段, 用于报告取证
	CharsKept string // 探针中原样保留下来的特殊字符
}

// Severity 漏洞严重级别。
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// XSSKind 漏洞类型。
type XSSKind string

const (
	KindReflected XSSKind = "reflected"
	KindStored    XSSKind = "stored"
	KindDOM       XSSKind = "dom"
)

// Confidence 置信度。浏览器实际执行过的为 Confirmed。
type Confidence string

const (
	ConfConfirmed Confidence = "confirmed" // 无头浏览器中确实执行了
	ConfProbable  Confidence = "probable"  // 逃逸成功但未捕获到执行
	// ConfInjectable 表示无害探针已确认这里可以注入, 但扫描器没有发送攻击载荷。
	//
	// 这是默认模式下的结论。探针只含随机字母和特殊字符, 不含 alert、script
	// 这类关键字, 因此几乎不会触发 WAF。一旦打出真实载荷, 请求特征立刻暴露,
	// 不仅会被拦, 还可能让整个来源 IP 被收紧策略, 之后连侦察都做不了,
	// 手工调绕过的机会也一并丢掉。载荷留给人来打。
	ConfInjectable Confidence = "injectable"
	ConfPossible   Confidence = "possible" // 仅有反射, 上下文可疑
)

// Finding 是一条最终输出的漏洞记录。
type Finding struct {
	ID         string        `json:"id"`
	Kind       XSSKind       `json:"kind"`
	Severity   Severity      `json:"severity"`
	Confidence Confidence    `json:"confidence"`
	URL        string        `json:"url"` // 注入点所在 URL
	Method     string        `json:"method"`
	Location   ParamLocation `json:"location"`
	Param      string        `json:"param"`
	Payload    string        `json:"payload"` // 实际发送过的载荷; 侦察模式下为空
	Context    Context       `json:"context"`
	Evidence   string        `json:"evidence"` // 响应中的取证片段

	// ---- 侦察结果: 全部由无害探针得出, 不依赖发送任何攻击载荷 ----

	// Kept 是在该位置原样存活下来的特殊字符。
	Kept string `json:"kept_chars,omitempty"`
	// Filtered 描述被过滤或编码的字符各自变成了什么。
	Filtered string `json:"filtered_chars,omitempty"`
	// Reflections 是该参数在响应中的回显次数。
	Reflections int `json:"reflections,omitempty"`
	// Suggested 是建议手工验证的载荷。扫描器并未发送它们,
	// 列出来是为了让人接手时不用从头分析上下文。
	Suggested []string `json:"suggested_payloads,omitempty"`
	// ProbeURL 是可直接打开、能看到探针回显位置的地址, 方便人工接手。
	ProbeURL string `json:"probe_url,omitempty"`

	TriggerURL string `json:"trigger_url"` // 存储型: 实际触发页面
	// FinalURL 是浏览器跟完重定向之后实际停在的地址。
	//
	// 必须单独记: 报告里写的是我们请求的那个地址, 而目标可能 301 到别处。
	// 实测 blogs.bing.com 的一篇文章 301 到了 azure.microsoft.com,
	// 数据流是在后者上观测到的, 报告却写着前者 —— 拿去提赏金会提错项目。
	// 只在跳到了别的主机时才有值, 同主机留空。
	FinalURL string `json:"final_url,omitempty"`
	// Bypassed 表示这条是用绕过写法打通的, 直白写法被目标的防护拦下了。
	// 这一点必须写进报告: 说明 WAF 确实在工作, 但它挡不住稍作变形的载荷。
	Bypassed    bool      `json:"bypassed_waf,omitempty"`
	DOMSink     string    `json:"dom_sink,omitempty"`
	DOMSource   string    `json:"dom_source,omitempty"`
	CURL        string    `json:"curl"` // 可直接复现的 curl 命令
	DetectedAt  time.Time `json:"detected_at"`
	Remediation string    `json:"remediation"`
}

// FindingKey 用于跨阶段去重: 同一个参数同一上下文只报一次。
func (f *Finding) FindingKey() string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", f.Kind, f.Method, stripQuery(f.URL), f.Location, f.Param, f.Context)
}

// SortFindings 按严重级别和置信度排序, 最该先看的排在最前。
func SortFindings(fs []*Finding) {
	rank := map[Severity]int{SevCritical: 0, SevHigh: 1, SevMedium: 2, SevLow: 3, SevInfo: 4}
	crank := map[Confidence]int{ConfConfirmed: 0, ConfProbable: 1, ConfInjectable: 2, ConfPossible: 3}
	sort.SliceStable(fs, func(i, j int) bool {
		if rank[fs[i].Severity] != rank[fs[j].Severity] {
			return rank[fs[i].Severity] < rank[fs[j].Severity]
		}
		if crank[fs[i].Confidence] != crank[fs[j].Confidence] {
			return crank[fs[i].Confidence] < crank[fs[j].Confidence]
		}
		return fs[i].URL < fs[j].URL
	})
}
