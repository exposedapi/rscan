// Package paramine 挖隐藏参数。
//
// XSS 扫不到, 很大一部分原因不是"这个参数转义得好", 而是**根本没测到这个参数**。
// 一个接口往往接受十来个参数, 而页面上只会写出来两三个:
//
//	/api/search?q=...                                     页面里写着 q
//	/api/search?q=..&debug=1&callback=cb&theme=dark&from=...  只有脚本里才知道
//
// rscan 已有的路子是"从脚本里挖参数名"(crawler.MineParamNames), 这解决了一半。
// 这个包补另外两半:
//
//  1. **挖得更多。** 从接口文档 (Swagger/OpenAPI/GraphQL introspection)、
//     响应里的 JSON 键、API 错误信息、页面注释、以及脚本里以字符串数组
//     形式出现的参数表里取名字。这几处是脚本静态挖矿拿不到的。
//
//  2. **发出去问一遍。** 光有名字不够 —— 名字可能属于别的接口。
//     真正的判据是"把这个名字拼上去, 响应有没有变化": 取值原样回显出来,
//     参数就算真的存在。这一步是纯观测, 不推断。
//
// 这一层不做任何"能不能注入"的判定, 那是扫描器的事。它只负责把
// "值得测的参数"从十几个变成几百个 —— 覆盖面就是扫描器能力的上限。
package paramine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/net/html"

	"github.com/r1s1226/rscan/internal/config"
	"github.com/r1s1226/rscan/internal/crawler"
	"github.com/r1s1226/rscan/internal/httpx"
	"github.com/r1s1226/rscan/internal/model"
	"github.com/r1s1226/rscan/internal/r1scan/wordlists"
)

// Options 控制参数挖掘。
type Options struct {
	// Candidates 是候选参数名。为空时用内嵌词表。
	Candidates []string
	// Endpoints 是要试探的接口。可以带 "via|" 前缀标记来源 (见 Via)。
	Endpoints []string
	// Budget 是本次最多发多少请求。<=0 表示不限 (仍受全局预算约束)。
	Budget int
	// Concurrency 是并发数。
	Concurrency int
	// Batch 是每批放几个候选参数进同一个请求。
	//
	// 1 最准 (每个参数一个请求), 但请求量等于候选数; 8 把请求量降到八分之一,
	// 代价是遇到"不认识参数就整体拒绝"的接口时会漏。默认 4。
	Batch int
	// MaxParamsPerEndpoint 是单个接口最多确认多少个参数, 0 表示不设。
	MaxParamsPerEndpoint int
	// OnEndpoint 每试完一个接口回调一次。图形界面靠它推动进度;
	// 命令行不设置它, 行为不变。
	OnEndpoint func(tried int)
}

// Discovery 是对一个接口确认下来的结果。
type Discovery struct {
	// Endpoint 是被试探的接口地址 (不含我们拼上去的候选参数)。
	Endpoint string
	// Reflected 是确认存在 (取值被回显) 的参数名。
	Reflected []string
	// Changed 是拼上之后响应体变了、但取值没有回显的参数名。
	//
	// 这一类同样算"参数被服务端读取了", 只是没把值写回页面。
	// 它们进不了反射型判定, 但值得登记 —— 二次请求、缓存键、
	// 原型链污染这类利用方式看的正是"参数被接受"。
	Changed []string
	// Status 是基线请求的状态码。
	Status int
	// Via 记录这个接口是从哪来的 (page/swagger/graphql/seed)。
	Via string
}

// Result 是一次参数挖掘的产出。
type Result struct {
	// Discoveries 只包含确实确认到参数的接口。
	Discoveries []Discovery
	// Points 是可以直接交给扫描器的注入点。
	Points []*model.InjectionPoint
	// Candidates 是本次用过的候选名字。
	Candidates []string
	// ProbedEndpoints 是被真正试探过的接口数。
	ProbedEndpoints int
	// Requests 是本次发出的请求数 (含基线)。
	Requests int64
	// BudgetHit 为真表示预算用尽而提前结束。
	BudgetHit bool

	// params 是全部确认存在的参数名, 按被接受的接口数排序。
	params []string
}

// AllParams 返回所有确认存在的参数名 (去重, 按被接受的接口数排序)。
func (r *Result) AllParams() []string { return r.params }

// Via 把接口地址与来源拼成一个标记, 供 Options.Endpoints 使用。
func Via(kind, addr string) string { return kind + "|" + addr }

// ---- 候选参数名收集 ----

// Collect 从一批响应正文里收集候选参数名。
//
// 只看目标自己吐出来的东西, 不查词表 —— 站点自己用过的名字命中率远高于
// 任何通用词表, 也不会出现"这个词在这个技术栈里根本没意义"的问题。
// 词表的作用是补那些一次都没露面的名字, 在后面合并。
func Collect(pages map[string]string) []string {
	count := map[string]int{}
	add := func(n string) { count[n]++ }
	for _, body := range pages {
		if len(body) > 512<<10 {
			body = body[:512<<10]
		}
		// 1. URL 查询串里出现过的名字。
		for _, m := range queryParamRe.FindAllStringSubmatch(body, 400) {
			if validParamName(m[1]) {
				add(m[1])
			}
		}
		// 2. JSON 键。
		for _, m := range jsonKeyRe.FindAllStringSubmatch(body, 300) {
			if validParamName(m[1]) {
				add(m[1])
			}
		}
		// 3. 脚本里读取参数的调用。
		for _, m := range getterRe.FindAllStringSubmatch(body, 200) {
			if validParamName(m[1]) {
				add(m[1])
			}
		}
		// 4. Swagger / OpenAPI 的 parameters 段与 schema 属性。
		for _, n := range swaggerParams(body) {
			if validParamName(n) {
				add(n)
			}
		}
		// 5. GraphQL introspection 的字段名。
		for _, n := range graphqlFields(body) {
			if validParamName(n) {
				add(n)
			}
		}
		// 6. 脚本里成批出现的字符串数组: ["a","b","c"]。
		//    这是业务字段名最密集的一处 —— 前端把要读的参数名列成一个表,
		//    一次就是十几个, 而它们在页面上一个都不出现。
		for _, m := range arrayLiteralRe.FindAllStringSubmatch(body, 200) {
			for _, n := range splitLiteral(m[1]) {
				if validParamName(n) {
					add(n)
				}
			}
		}
		// 7. 表单字段: 按定义就是服务端认识的参数。
		for _, n := range HTMLParams(body) {
			if validParamName(n) {
				add(n)
			}
		}
		// 8. 错误信息里点名"参数 x 不合法"的措辞。
		for _, m := range errorParamRe.FindAllStringSubmatch(body, 100) {
			if validParamName(m[1]) {
				add(m[1])
			}
		}
	}
	out := make([]string, 0, len(count))
	for n := range count {
		out = append(out, n)
	}
	// 出现次数多的排前面: 一个名字在站点里出现十次, 说明它是真在用的业务字段。
	sort.Slice(out, func(i, j int) bool {
		if count[out[i]] != count[out[j]] {
			return count[out[i]] > count[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

var (
	queryParamRe = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_.\-]{0,40})=`)
	jsonKeyRe    = regexp.MustCompile(`"([A-Za-z_][A-Za-z0-9_]{1,40})"\s*:`)
	getterRe     = regexp.MustCompile(`(?i)(?:getParameterByName|getQueryParam|getUrlParam|getParam|getParamValue|getQueryString|getUrlParameter|queryParam|searchParam|urlParam|getSearchParam|getRequestParameter)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_.\-]{0,40})["']`)
	// 数组字面量的匹配只做粗筛: 整对方括号里的内容抓出来, 再交给
	// splitLiteral 逐个取引号里的词。
	//
	// 刻意不在正则里做"至少两个元素"这类判断: RE2 对嵌套重复组
	// (`(?:"x",)+` 这种) 的接受度不稳定, 同一个写法在测试里能编译、
	// 换个上下文就不匹配 —— 靠它当过滤器只会得到一个静默失效的规则。
	arrayLiteralRe = regexp.MustCompile(`\[(\s*"[^"]{1,40}"[^\]]*)\]`)
	errorParamRe   = regexp.MustCompile(`(?i)(?:parameter|param|field|argument|属性|参数|字段)\s*["'` + "`" + `]?([A-Za-z_][A-Za-z0-9_.\-]{1,40})["'` + "`" + `]?\s*(?:is\s+)?(?:required|missing|invalid|not\s+found|must\s+be|不得为空|不能为空|无效|缺失|必填)`)
	jsonStringRe   = regexp.MustCompile(`"([^"\\]{1,30})"`)
)

// validParamName 判断一个字符串像不像参数名。
//
// 长度下限是 1: 单字母参数名在真实接口里非常常见 (q、p、v、t 都是),
// 按长度把它们挡掉等于漏掉一整类注入点。
func validParamName(n string) bool {
	if n == "" || len(n) > 40 {
		return false
	}
	c := n[0]
	if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
		return false
	}
	for i := 0; i < len(n); i++ {
		ch := n[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '_', ch == '.', ch == '-':
		default:
			return false
		}
	}
	return !noiseNames[strings.ToLower(n)]
}

// noiseNames 是明显不是请求参数的名字。
//
// 不过滤的话, 从 JSON 键和脚本字符串里挖出来的大半是内部变量、
// 事件名和类型名 —— 拿去试探只会白花请求预算。
var noiseNames = map[string]bool{
	"length": true, "prototype": true, "constructor": true, "tostring": true,
	"valueof": true, "hasownproperty": true, "undefined": true, "function": true,
	"object": true, "string": true, "number": true, "boolean": true, "array": true,
	"null": true, "true": true, "false": true, "type": true, "name": false,
	"data": false, "code": false, "status": false, "message": false,
}

// splitLiteral 拆开一个 JS 字符串数组字面量。
func splitLiteral(s string) []string {
	var out []string
	for _, m := range jsonStringRe.FindAllStringSubmatch(s, 64) {
		out = append(out, m[1])
	}
	return out
}

// swaggerParams 从 Swagger/OpenAPI 文档里取参数名。
func swaggerParams(body string) []string {
	if !strings.Contains(body, "\"parameters\"") && !strings.Contains(body, "\"paths\"") {
		return nil
	}
	var doc struct {
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name string `json:"name"`
			} `json:"parameters"`
		} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil
	}
	var out []string
	for _, methods := range doc.Paths {
		for _, op := range methods {
			for _, p := range op.Parameters {
				out = append(out, p.Name)
			}
		}
	}
	for _, sc := range doc.Components.Schemas {
		for name := range sc.Properties {
			out = append(out, name)
		}
	}
	return out
}

// graphqlFields 从 GraphQL introspection 结果里取字段名。
//
// introspection 是唯一一种"服务端主动把全部可查询字段列出来"的接口,
// 而这些字段名在页面上往往一个都不出现 —— 客户端用的是别名。
func graphqlFields(body string) []string {
	if !strings.Contains(body, "__schema") && !strings.Contains(body, "\"fields\"") {
		return nil
	}
	var doc struct {
		Data struct {
			Schema struct {
				Types []struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return nil
	}
	var out []string
	for _, t := range doc.Data.Schema.Types {
		for _, f := range t.Fields {
			out = append(out, f.Name)
		}
	}
	return out
}

// HTMLParams 从一个 HTML 页面里挖出表单字段名与输入框名字。
func HTMLParams(body string) []string {
	if len(body) > 2<<20 {
		body = body[:2<<20]
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var out []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "input", "select", "textarea", "button":
				for _, a := range n.Attr {
					switch strings.ToLower(a.Key) {
					case "name", "ng-model", "v-model":
						name := strings.TrimPrefix(a.Val, "data.")
						if validParamName(name) {
							out = append(out, name)
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// ScriptParams 用 rscan 自己的挖矿逻辑从脚本正文里取参数名。
//
// 直接复用 crawler 的实现, 而不是在这里再写一套正则: 那边踩过的坑
// (CSS 类名、模板变量、噪声词) 都以黑名单的形式沉淀下来了,
// 重写一遍只会把踩过的坑再踩一遍。
func ScriptParams(scripts []string) []string {
	var out []string
	for _, js := range scripts {
		out = append(out, crawler.MineParamNames(js)...)
		for _, e := range crawler.MineEndpoints(js) {
			out = append(out, e.Params...)
		}
	}
	return out
}

// ---- 反射确认 ----

// batchTaint 给第 i 个候选参数生成一批可区分的污点取值。
//
// 同一批里每个参数拿到的取值不一样, 响应里出现了哪一段就知道是哪个参数被回显了
// —— 一次请求能问清好几个参数。取值只用大小写敏感的字母数字:
// 这一步只想知道"参数存不存在", 掺进特殊字符会把 WAF 招来,
// 而字符转义也会干扰判读。
func batchTaint(i int) string { return fmt.Sprintf("r1p%02dZq", i) }

// Discover 对一批接口试探候选参数, 返回真正被接受的参数。
func Discover(ctx context.Context, cfg *config.Config, cli *httpx.Client, opt Options, logf func(string, ...any)) *Result {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	res := &Result{}
	if len(opt.Endpoints) == 0 {
		return res
	}
	if opt.Concurrency < 1 {
		opt.Concurrency = 6
	}
	if opt.Batch < 1 {
		opt.Batch = 4
	}
	if opt.Batch > 16 {
		opt.Batch = 16
	}
	cands := dedupe(opt.Candidates)
	if len(cands) == 0 {
		cands = wordlists.ParamCandidates()
	}
	if len(cands) == 0 {
		return res
	}

	budget := opt.Budget
	if budget <= 0 {
		budget = 1 << 30
	}
	var spent atomic.Int64
	var budgetHit atomic.Bool

	// 每批的污点取值只算一次: 同一个位置上的取值在同一轮里固定,
	// 不同接口的结果才可以横向对比。
	tokens := make([]string, len(cands))
	for i := range cands {
		tokens[i] = batchTaint(i % 100)
	}

	type job struct {
		endpoint string
		via      string
	}
	work := make(chan job, opt.Concurrency*2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := map[string]int{}

	for i := 0; i < opt.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				if ctx.Err() != nil {
					continue
				}
				if spent.Load() >= int64(budget) {
					budgetHit.Store(true)
					continue
				}
				d, points := probeEndpoint(ctx, cfg, cli, j.endpoint, j.via, cands, tokens, opt, &spent, int64(budget), &budgetHit)
				mu.Lock()
				res.Requests += d.requests
				res.ProbedEndpoints++
				done := res.ProbedEndpoints
				if len(d.Reflected) > 0 || len(d.Changed) > 0 {
					res.Discoveries = append(res.Discoveries, Discovery{
						Endpoint:  j.endpoint,
						Reflected: d.Reflected,
						Changed:   d.Changed,
						Status:    d.status,
						Via:       j.via,
					})
					for _, n := range append(append([]string{}, d.Reflected...), d.Changed...) {
						accepted[n]++
					}
					res.Points = append(res.Points, points...)
				}
				mu.Unlock()
				if opt.OnEndpoint != nil {
					opt.OnEndpoint(done)
				}
			}
		}()
	}

	for _, ep := range opt.Endpoints {
		via, addr := splitVia(ep)
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			continue
		}
		// 只在没有查询串的干净地址上拼参数: 已经有查询串的地址由扫描器
		// 自己处理, 在这里动它容易把已有参数挤掉。
		if u.RawQuery != "" {
			continue
		}
		if !cfg.InScope(addr) {
			continue
		}
		work <- job{endpoint: addr, via: via}
	}
	close(work)
	wg.Wait()

	// 参数名按"被多少个接口接受"排序: 一个名字在十几个接口上都被接受,
	// 说明它是个全局参数 (debug/from/callback 这类), 值得优先测。
	names := make([]string, 0, len(accepted))
	for n := range accepted {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if accepted[names[i]] != accepted[names[j]] {
			return accepted[names[i]] > accepted[names[j]]
		}
		return names[i] < names[j]
	})

	res.Candidates = cands
	res.params = names
	res.BudgetHit = budgetHit.Load()
	sort.SliceStable(res.Discoveries, func(i, j int) bool {
		a, b := len(res.Discoveries[i].Reflected), len(res.Discoveries[j].Reflected)
		if a != b {
			return a > b
		}
		return res.Discoveries[i].Endpoint < res.Discoveries[j].Endpoint
	})
	logf("参数挖掘: 试了 %d 个接口, 其中 %d 个接口上有额外参数被接受",
		res.ProbedEndpoints, len(res.Discoveries))
	return res
}

// splitVia 拆开 "via|url" 形式的接口标记。没有标记时 via 为空。
func splitVia(s string) (via, addr string) {
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return "", s
	}
	if i := strings.IndexByte(s, '|'); i > 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}

type endpointProbe struct {
	Reflected []string
	Changed   []string
	status    int
	requests  int64
}

// probeEndpoint 在一个接口上分批试探候选参数。
func probeEndpoint(ctx context.Context, cfg *config.Config, cli *httpx.Client, endpoint, via string, cands, tokens []string, opt Options, spent *atomic.Int64, budget int64, budgetHit *atomic.Bool) (endpointProbe, []*model.InjectionPoint) {
	var out endpointProbe

	base, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: endpoint})
	if err != nil || base == nil {
		return out, nil
	}
	out.requests++
	out.status = base.Status
	baseKey := bodyKey(base)
	baseLen := len(base.Body)

	var (
		reflected []string
		changed   []string
		points    []*model.InjectionPoint
	)
	seen := map[string]bool{}

	for start := 0; start < len(cands) && ctx.Err() == nil; start += opt.Batch {
		if spent.Load() >= budget {
			budgetHit.Store(true)
			break
		}
		spent.Add(1)

		end := start + opt.Batch
		if end > len(cands) {
			end = len(cands)
		}
		put := map[string]string{}
		for i, n := range cands[start:end] {
			if !seen[n] {
				put[n] = tokens[start+i]
			}
		}
		if len(put) == 0 {
			continue
		}
		target, err := httpx.MergeQuery(endpoint, toValues(put))
		if err != nil {
			continue
		}
		resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: target})
		out.requests++
		if err != nil || resp == nil {
			continue
		}
		if resp.Blocked {
			// 被拦了就不再往下试: 继续打只会让这台机器的策略更紧,
			// 之后连正常侦察都做不了。
			break
		}
		text := resp.Text()
		for n, tok := range put {
			seen[n] = true
			if strings.Contains(text, tok) {
				reflected = append(reflected, n)
				continue
			}
			// 取值没回显, 但响应确实变了: 服务端读了这个参数。
			// 判据用状态码 / 长度差 / 正文摘要三者之一, 不比完整正文 ——
			// 带时间戳的站点每次响应都不一样, 按内容比会把所有参数都判成"被接受"。
			if resp.Status != out.status || absInt(len(resp.Body)-baseLen) > 8 || bodyKey(resp) != baseKey {
				changed = append(changed, n)
			}
		}
	}

	// 给确认存在的参数生成注入点。取值留空: 真实取值未知,
	// 而空值反而避免了带上业务数据。
	for _, n := range append(append([]string{}, reflected...), changed...) {
		if cfg.SkipParam(n) {
			continue
		}
		if opt.MaxParamsPerEndpoint > 0 && len(points) >= opt.MaxParamsPerEndpoint {
			break
		}
		req := &model.Request{Method: http.MethodGet, URL: endpoint, Params: map[string][]string{n: {""}}}
		points = append(points, &model.InjectionPoint{
			Base:     req,
			Location: model.LocQuery,
			Name:     n,
			Original: "",
		})
	}
	out.Reflected = reflected
	out.Changed = changed
	return out, points
}

// bodyKey 是响应正文的一个廉价摘要, 用来判断"响应变没变"。
//
// 刻意不用哈希: 带时间戳或随机 ID 的响应每次哈希都不同,
// 按哈希比会把每一个候选参数都判成"被接受了"。
// 这里用长度 + 前 4KB 里非空白字符的个数, 对内容变化敏感、对抖动不敏感。
func bodyKey(r *httpx.Response) string {
	if r == nil {
		return ""
	}
	b := r.Body
	if len(b) > 4096 {
		b = b[:4096]
	}
	nz := 0
	for _, c := range b {
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			nz++
		}
	}
	return fmt.Sprintf("%d:%d", len(r.Body), nz)
}

func toValues(m map[string]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = []string{v}
	}
	return out
}

func absInt(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// FetchPages 取回一批页面 (以及页面上提到的接口文档), 供 Collect 使用。
// 返回 地址 -> 正文。
func FetchPages(ctx context.Context, cfg *config.Config, cli *httpx.Client, pages []string, budget int, logf func(string, ...any)) map[string]string {
	out := map[string]string{}
	if budget <= 0 {
		budget = len(pages)
	}
	var extra []string
	for i, p := range pages {
		if i >= budget || ctx.Err() != nil {
			break
		}
		if !cfg.InScope(p) {
			continue
		}
		resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: p})
		if err != nil || resp == nil || resp.Blocked {
			continue
		}
		if len(resp.Body) == 0 || len(resp.Body) > 4<<20 {
			continue
		}
		out[p] = resp.Text()
		// 顺手记下页面里提到的接口文档地址: 一份 swagger.json 里的参数名
		// 比一百个页面加起来还全。
		extra = append(extra, docLinks(resp.Text(), p)...)
	}
	// 接口文档单独取, 最多 8 份 —— 它们是参数名密度最高的东西。
	taken := 0
	for _, d := range dedupe(extra) {
		if taken >= 8 || ctx.Err() != nil {
			break
		}
		resp, err := cli.Do(ctx, &model.Request{Method: http.MethodGet, URL: d})
		if err != nil || resp == nil || resp.Blocked || len(resp.Body) == 0 {
			continue
		}
		if len(resp.Body) > 8<<20 {
			continue
		}
		out[d] = resp.Text()
		taken++
	}
	if taken > 0 && logf != nil {
		logf("参数挖掘: 另外取了 %d 份接口文档", taken)
	}
	return out
}

// docPathRe 从页面里找出接口文档/描述文件的地址。
var docPathRe = regexp.MustCompile(`(?i)["']([^"'\s]{0,200}(?:swagger|openapi|api-docs|api\.json|graphql|schema\.json|actuator/mappings)[^"'\s]{0,100})["']`)

func docLinks(body, page string) []string {
	base, err := url.Parse(page)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range docPathRe.FindAllStringSubmatch(body, 20) {
		raw := strings.Trim(strings.TrimSpace(m[1]), `"'\`)
		if raw == "" || strings.HasPrefix(raw, "data:") {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		abs := base.ResolveReference(u)
		if abs.Scheme != "http" && abs.Scheme != "https" {
			continue
		}
		if !strings.EqualFold(abs.Host, base.Host) {
			continue
		}
		out = append(out, abs.String())
	}
	return out
}
