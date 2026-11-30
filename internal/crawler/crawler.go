// Package crawler 负责发现可注入的入口点。
//
// 企业站点动辄上万个 URL, 但真正不同的"端点"通常只有几百个。
// 这里用端点签名做归并: /product/1?id=1 和 /product/2?id=2 只扫一次,
// 否则同一段模板代码会被重复测试上千遍, 请求预算全部浪费在重复劳动上。
package crawler

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/model"
)

// 写进路径里的会话令牌。
//
// Servlet 容器在客户端不带 Cookie 时会把会话 ID 改写进每一条链接
// (/list;jsessionid=8F3A...), ASP.NET 的无 Cookie 会话则是 /(S(xxxx))/list.aspx。
// 爬虫没有 Cookie 罐, 于是服务端每个响应都可能给同一个页面发一个全新的 URL ——
// 在去重键看来它们全是"新页面", 每个都要抓、每个都长出新的路径注入点,
// 站点有多少条链接就放大多少倍。
//
// 但令牌又不能一剥了之: 爬虫没有 Cookie 罐, 令牌就是它唯一的会话连续性。
// 真实的 Tomcat 在会话建立之后, 每条链接重发的是同一个 ID, 服务端的会话状态
// ("先看过 /list 才让进 /private") 就靠它接续。把令牌从要抓取的地址里剥掉,
// 私有区域整片 403, 连同里面的查询参数一起丢。所以令牌只参与"去重键":
//
//   - stripSessionTokens 把令牌整个去掉, 只给归档地址用 (归档里的令牌早已失效);
//   - sessionKey 只把令牌的取值抹成固定占位, 结构留着。带令牌的写法和不带令牌的写法
//     因此是两个不同的键 —— 不带令牌的请求没有会话, 顶替不了带令牌的那一次。
//
// 键只用来判重, 抓取和登记注入点用的永远是服务端原样给出的地址。
//
// 两条正则都刻意写得很窄: 只认已知的会话名 (jsessionid 等) 和 ASP.NET 的
// (S|A|F|X)(...) 结构, 绝不动通用的 ";a=b" 矩阵参数 —— 那是业务自己的语义,
// 去掉会把不同的资源混成一个。
var (
	sessionParamRe     = regexp.MustCompile(`(?i);(?:jsessionid|phpsessid|sessionid|sessid|cfid|cftoken)=[^/?#;]*`)
	aspnetCookielessRe = regexp.MustCompile(`/\((?:[SAFX]\([^)]*\))+\)`)
)

// aspnetKeyShape 是 sessionKey 里 ASP.NET 无 Cookie 令牌段的固定写法。
// 段本身留着 (段数不变, 路径形状的键不会错位), 只是里面的会话 ID 不见了。
const aspnetKeyShape = "/(S())"

// stripSessionTokens 去掉 URL 路径部分里的会话令牌, 其余原样返回。
// 结果只该用在"令牌已经没有价值"的地方 (归档地址); 要抓取的地址不能过它。
func stripSessionTokens(raw string) string {
	return rewriteSessionTokens(raw, false)
}

// sessionKey 返回 URL 的"去重键": 路径里会话令牌的取值被抹掉, 其余原样。
// 没有令牌的 URL 原样返回 (同一个字符串, 不分配), 所以对没有令牌的站点,
// 用键去重和直接用 URL 去重完全等价。
//
//	/list;jsessionid=8F3A  ->  /list;jsessionid=
//	/(S(lit3py55))/a.aspx  ->  /(S())/a.aspx
//
// 返回值只用来比较, 绝不能拿去请求或登记成注入点。
func sessionKey(raw string) string {
	return rewriteSessionTokens(raw, true)
}

// rewriteSessionTokens 对 URL 路径部分里的会话令牌做改写: keepShape 为假时整个去掉,
// 为真时只把取值抹成占位。
//
// 只处理路径, 不碰查询串和片段: ";jsessionid=" 是路径参数的写法,
// 出现在查询串里就是别的东西了, 而且那里的值后面还可能跟着 &, 正则会连带吃掉。
// 热路径上几乎所有 URL 都不含令牌, 先用子串判断挡掉, 不进正则。
func rewriteSessionTokens(raw string, keepShape bool) string {
	end := strings.IndexAny(raw, "?#")
	if end < 0 {
		end = len(raw)
	}
	path := raw[:end]
	if strings.IndexByte(path, ';') < 0 && !strings.Contains(path, "/(") {
		return raw
	}
	var clean string
	if keepShape {
		clean = sessionParamRe.ReplaceAllStringFunc(path, func(m string) string {
			return m[:strings.IndexByte(m, '=')+1] // 只留 ";名字="
		})
		clean = aspnetCookielessRe.ReplaceAllLiteralString(clean, aspnetKeyShape)
	} else {
		clean = sessionParamRe.ReplaceAllString(path, "")
		clean = aspnetCookielessRe.ReplaceAllString(clean, "")
	}
	if clean == path {
		return raw
	}
	return clean + raw[end:]
}

// normalizeURL 去掉片段并规整路径, 用于抓取去重。
// 会话令牌原样保留: 见 sessionKey。
func normalizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Fragment = ""
	// 主机名不分大小写: HTTP://EX.COM/a 与 ex.com/a 是同一个页面, 原来是两个不同的判重键, 同一页抓两遍、签名也被拆成两份。
	u.Host = strings.ToLower(u.Host)
	// 查询串里的裸空格 / 引号 / 尖括号 / 非 ASCII 字节按浏览器的规则编码成 %XX (已有的 %XX 不动, 见 encodeRawQuery):
	// 原样发出去是畸形请求行, 服务端回 400, 这一页永远抓不到。
	u.RawQuery = encodeRawQuery(u.RawQuery)
	if u.Path == "" {
		u.Path = "/"
	}
	// 统一默认端口写法
	if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
		u.Host = u.Hostname()
	}
	return u.String()
}

// digitsToPlaceholder 把路径里的纯数字段替换成占位符。
// /order/10086/detail 与 /order/10087/detail 走的是同一段代码, 没必要都扫。
func digitsToPlaceholder(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if s == "" {
			continue
		}
		allDigit := true
		for k := 0; k < len(s); k++ {
			if s[k] < '0' || s[k] > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			segs[i] = "{n}"
			continue
		}
		// 十六进制串通常是 ID 或哈希。
		//
		// 长度门槛原来定在 32, 结果漏掉了一大类: 实测某站点的图片服务用的是
		// 25 位大写十六进制 ID, 每个都算成独立端点, 光一个 servlet 就撑出
		// 五千多个注入点。八位起判即可, 真实路径段很少是纯十六进制还超过八位。
		if len(s) >= 8 && isHex(s) {
			segs[i] = "{hash}"
			continue
		}
		if isUUID(s) {
			segs[i] = "{uuid}"
			continue
		}
		if looksRandom(s) {
			segs[i] = "{tok}"
			continue
		}
		// 以上都没认出来的段, 再看三种常见的"编号页"写法。放在最后是刻意的:
		// 只有原来原样放行的段才会被改写, 已有的归一化结果一个字节都不变。
		segs[i] = foldIDShapes(s)
	}
	return strings.Join(segs, "/")
}

// numericPageExts 是"<数字>.<扩展名>"这种编号页认的扩展名。
// 只收内容站点按编号出页面的常见后缀; 不认的扩展名 (.js、.css、.pdf ...) 原样放行。
var numericPageExts = map[string]bool{
	"html": true, "htm": true, "shtml": true, "shtm": true,
	"asp": true, "aspx": true, "php": true, "jsp": true,
}

// minIDSuffixDigits 是"名字_编号"里编号至少几位才算 ID。
// 三位起: 一两位的 (-2、_10) 多半是页码或版本号, 是真的不同的东西;
// 三位以上基本就是自增主键, 详情页几千个的那种。
const minIDSuffixDigits = 3

// foldIDShapes 把一个路径段里"编号页"的写法折成占位符, 认不出就原样返回。
//
// 这是 digitsToPlaceholder 里数字 ID 归一的延伸, 同一套抓取策略 (前几个实例照抓,
// 其余只登记注入点), 只是补上原来漏掉的三种写法。实测内容站点的归档里,
// 它们各自能撑出成百上千个"不同端点", 而背后是同一段模板:
//
//	12345.html            纯编号 + 扩展名 (/news/12345.html)
//	2026-09-05, 2026-09   ISO 日期 (日历、按月归档)
//	fusionConference_1082 名字 + 分隔符 + 编号 (some-title-20687, article_1082.html)
//
// 第三种保留前面的名字: some-title-{n} 与 other-title-{n} 仍是两个端点,
// 只有名字完全相同、仅编号不同的才会并到一起, 不会把不同的处理器混成一个。
func foldIDShapes(s string) string {
	// <数字>.<扩展名>
	if dot := strings.IndexByte(s, '.'); dot > 0 && isAllDigits(s[:dot]) && numericPageExts[strings.ToLower(s[dot+1:])] {
		return "{n}" + s[dot:]
	}
	if isISODate(s) {
		return "{date}"
	}
	// 名字 + [-_] + 至少三位编号, 可带 .htm/.html 结尾
	end := len(s)
	switch {
	case hasSuffixFold(s, ".html"):
		end -= len(".html")
	case hasSuffixFold(s, ".htm"):
		end -= len(".htm")
	}
	i := end
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	// i >= 2: 分隔符前面至少还有一个字符, 光是 "-123" 不算"名字_编号"
	if end-i < minIDSuffixDigits || i < 2 || (s[i-1] != '-' && s[i-1] != '_') {
		return s
	}
	return s[:i] + "{n}" + s[end:]
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasSuffixFold(s, suffix string) bool {
	return len(s) > len(suffix) && strings.EqualFold(s[len(s)-len(suffix):], suffix)
}

// isISODate 判断一个路径段是不是 YYYY-MM 或 YYYY-MM-DD。
// 年份限定在 19xx/20xx, 月 01-12, 日 01-31: 卡得紧一点, 免得把 4000-12 这类编码当成日期。
func isISODate(s string) bool {
	if len(s) != 7 && len(s) != 10 {
		return false
	}
	num := func(from, to int) int {
		n := 0
		for k := from; k < to; k++ {
			if s[k] < '0' || s[k] > '9' {
				return -1
			}
			n = n*10 + int(s[k]-'0')
		}
		return n
	}
	if y := num(0, 4); y < 1900 || y > 2099 || s[4] != '-' {
		return false
	}
	if m := num(5, 7); m < 1 || m > 12 {
		return false
	}
	if len(s) == 7 {
		return true
	}
	d := num(8, 10)
	return s[7] == '-' && d >= 1 && d <= 31
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// endpointSignature 生成端点签名: 方法 + 归一化路径 + 排序后的参数名。
// 参数值不参与签名, 因为值不同不代表代码路径不同。
func endpointSignature(method, rawURL string, paramNames []string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return method + " " + rawURL
	}
	names := append([]string(nil), paramNames...)
	sort.Strings(names)
	return strings.ToUpper(method) + " " + u.Host + digitsToPlaceholder(u.Path) + " [" + strings.Join(names, ",") + "]"
}

// paramNamesOf 收集一个请求上的全部参数名。
func paramNamesOf(r *model.Request) []string {
	var out []string
	if u, err := url.Parse(r.URL); err == nil {
		for k := range u.Query() {
			out = append(out, k)
		}
	}
	for k := range r.Params {
		out = append(out, k)
	}
	return out
}

// newRequest 构造一个带默认请求头的请求。
func newRequest(method, rawURL string) *model.Request {
	return &model.Request{
		Method:   strings.ToUpper(method),
		URL:      rawURL,
		Headers:  http.Header{},
		BodyKind: model.BodyNone,
		Params:   map[string][]string{},
	}
}

// stripFragmentURL 去掉 URL 上的片段, 用作页面的稳定键。
func stripFragmentURL(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// maxPagesPerEndpoint 是同一个端点最多抓取的实例数。
//
// 内容型站点的详情页动辄上万个, 但它们由同一段模板渲染, 扫第一个和扫第一万个
// 得到的结论完全一样。不限量的话, 页面预算会被一类页面全部吃光,
// 站点上真正不同的入口反而一个都轮不到。
const maxPagesPerEndpoint = 3

// MaxPagesPerEndpoint 是 maxPagesPerEndpoint 的导出副本, 只供引擎在覆盖说明里报出这个数。
const MaxPagesPerEndpoint = maxPagesPerEndpoint

// queryNamesOf 返回一个 URL 上的查询参数名。
func queryNamesOf(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var out []string
	for k := range u.Query() {
		out = append(out, k)
	}
	return out
}

// isUUID 判断一个路径段是否是 UUID。
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			l := c | 0x20
			if !((c >= '0' && c <= '9') || (l >= 'a' && l <= 'f')) {
				return false
			}
		}
	}
	return true
}

// looksRandom 判断一个路径段是否像随机令牌。
//
// 判据是同时含大小写字母和数字、且长度够长。业务上有意义的路径段
// 几乎都是单一大小写的单词或短横线连接的词组, 不会长这样。
// 这类段不归一的话, 每个随机 ID 都会算成一个独立端点,
// 归档里几千条 /c/xxxx/yyyy 就会把端点预算占满。
func looksRandom(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	// 纯字母的驼峰词串 (ForgotPasswordConfirmation) 是 .NET 风格无扩展名处理器的名字,
	// 每个名字是独立的真实端点, 不是随机令牌; 折成 {tok} 会让第 4 个起全部抓不到。
	// 只豁免"每个词 = 大写 + 至少两个小写"的纯字母串, 含数字的仍按下面的规则折叠;
	// 每个名字各成签名, 仍受每签名 maxPagesPerEndpoint 页的限制。
	if isCamelWords(s) {
		return false
	}
	var upper, lower, digit int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		case c == '-' || c == '_':
			// 短横线和下划线常见于正常的 slug, 出现就不当随机串
			return false
		default:
			return false
		}
	}
	// 三类字符都有, 说明不是自然词
	if upper > 0 && lower > 0 && digit > 0 {
		return true
	}
	// 大小写混排且够长
	if upper >= 2 && lower >= 2 && len(s) >= 16 {
		return true
	}
	// 够长且数字占比不低。业务上有意义的路径段很少长这样,
	// 而各类自增 ID、时间戳拼接、短哈希都会落进来。
	return len(s) >= 12 && digit >= 3
}

// hostOfURL 取出 URL 的主机名, 用作按主机限量的键。
func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// IsWildcard 判断一个目标是否是通配符写法, 例如 *.example.com。
func IsWildcard(target string) bool {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	return strings.HasPrefix(t, "*.")
}

// WildcardDomain 从通配符目标里取出域名部分。
func WildcardDomain(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimPrefix(t, "*.")
	t = strings.TrimSuffix(t, "/")
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// isCamelWords 判断 s 是否匹配 ^([A-Z][a-z]{2,}){2,}$。
func isCamelWords(s string) bool {
	words, i := 0, 0
	for i < len(s) {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
		i++
		lower := 0
		for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
			i++
			lower++
		}
		if lower < 2 {
			return false
		}
		words++
	}
	return words >= 2
}
