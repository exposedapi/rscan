// Package block 识别 WAF、CDN 等防护设备返回的拦截页。
//
// 识别拦截是扫描器必须做的事。被拦之后什么漏洞也发现不了, 如果此时安静地
// 输出"未发现漏洞", 使用者会据此认为目标是安全的。这个结论是假的,
// 而且比直接报错危险得多 —— 报错至少会让人去查, 假的安全结论不会。
package block

import "strings"

// titleMarks 是各类防护产品拦截页的标题特征。
var titleMarks = []string{
	"access denied",
	"forbidden",
	"attention required",
	"just a moment",
	"security check",
	"request blocked",
	"request rejected",
	"are you a robot",
	"captcha",
	"访问被拒绝",
	"请求被拦截",
	"安全验证",
}

// bodyMarks 是拦截页正文里的典型痕迹。
var bodyMarks = []string{
	"errors.edgesuite.net", // Akamai
	"cloudflare",
	"incapsula",
	"imperva",
	"you don't have permission to access",
	"datadome",
	"mod_security",
	"modsecurity",
	"the requested url was rejected",
	"blocked by",
	"access to this page has been denied",
}

// maxBlockPageSize 是拦截页的经验体积上限。
// 正常业务页面几乎不会只有一两千字节, 拦截页几乎总是很短。
const maxBlockPageSize = 1500

// Looks 只根据页面内容判断是否来自防护设备, 不涉及状态码。
//
// 判定必须依据明确的防护产品特征, 不能只凭"页面很短又没标题"。
// 正常的 404 页面同样又短又没标题, 按体积判会把它误当成拦截,
// 扫描器于是对着一个健康的站点报"被防护拦截", 并停掉本来能走的探测通道。
//
// 体积检查仍然保留, 但只作为前置过滤: 一篇正文里恰好提到 cloudflare 的新闻,
// 或者标题里含 forbidden 的文章, 都不该因为关键字命中就被判成拦截页。
func Looks(title, body string, bodyLen int) bool {
	if bodyLen <= 0 || bodyLen >= maxBlockPageSize {
		return false
	}
	t := strings.ToLower(title)
	for _, s := range titleMarks {
		if strings.Contains(t, s) {
			return true
		}
	}
	low := strings.ToLower(body)
	for _, s := range bodyMarks {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// LooksHTTP 结合 HTTP 状态码判断是否被拦截。
//
// 有状态码可用时判据更强: 一个又短、又没标题、状态码还是 403 或 429 的响应,
// 基本可以断定是防护设备返回的。只有这一层才敢用"无标题"这条弱规则,
// 浏览器那边拿不到状态码, 就只认明确的防护特征。
func LooksHTTP(status int, body string) bool {
	if len(body) >= maxBlockPageSize {
		return false
	}
	if Looks(ExtractTitle(body), body, len(body)) {
		return true
	}
	switch status {
	// 412 是 mod_security 与 OWASP CRS 的默认拒绝码,
	// 418 是 DataDome 拦截机器人时用的码, 两者都不是业务语义。
	case 403, 406, 412, 418, 429, 503:
		return strings.TrimSpace(ExtractTitle(body)) == ""
	}
	return false
}

// asciiLower 只把 ASCII 大写字母就地转成小写。
//
// 必须用它而不是 strings.ToLower: 后者按 Unicode 规则转换, 会改变字节长度 ——
// 非 UTF-8 的字节被替换成 U+FFFD 会膨胀成三字节, 土耳其语的 İ 则会缩短。
// 一旦长度变了, 在小写副本上算出的下标就不能再拿去切原串。
//
// 实测踩过: 主机探测抓到一个非 UTF-8 的响应体, 875 字节转换后涨到一千多字节,
// <title 匹配到的下标越过了原串末尾, 直接 panic 把整轮扫描打断。
// 反方向不会崩, 但会静默取出错位的标题, 更难发现。
//
// 这里要找的 <title、> 和 </title> 全是 ASCII, 逐字节处理就够, 长度必然不变。
func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// ExtractTitle 从 HTML 里取出 title 文本, 不做完整解析。
func ExtractTitle(body string) string {
	low := asciiLower(body)
	i := strings.Index(low, "<title")
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(body[i:], '>')
	if j < 0 {
		return ""
	}
	start := i + j + 1
	if start > len(body) {
		return ""
	}
	k := strings.Index(low[start:], "</title>")
	if k < 0 {
		return ""
	}
	return strings.TrimSpace(body[start : start+k])
}
