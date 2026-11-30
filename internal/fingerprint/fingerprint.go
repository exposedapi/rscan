// Package fingerprint 从响应特征识别目标使用的技术, 并给出该技术已知会暴露的入口。
//
// 这和盲目爆破路径是两回事。有些主机根本没有可爬的内容: 根路径返回一个 JSON 错误,
// 没有任何链接、表单或脚本, 爬虫走到这里就断了。但那段错误响应本身就是证据 ——
// 它是某个产品的标准输出格式。认出产品之后, 去看它已知会暴露哪些端点,
// 是有依据的推断, 不是穷举。
//
// 判据是产品文档和公开资料里写明的路径, 每个产品只有十来条, 而不是几万条字典。
package fingerprint

import (
	"net/http"
	"regexp"
	"strings"
)

// Entry 是一个已知入口: 路径加上该路径常见的参数。
type Entry struct {
	Path   string
	Params []string
}

// Signature 是识别某个产品的一条证据。
type Signature struct {
	Tech string
	// Header 非空时按响应头匹配。
	Header   string
	HeaderRe *regexp.Regexp
	// BodyRe 非空时按响应正文匹配。
	BodyRe *regexp.Regexp
	// Cookie 非空时按 Set-Cookie 里的名字匹配。
	Cookie string
	// Why 说明这条证据是什么, 会打印给使用者看。
	Why string
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// signatures 是识别规则。
//
// 每条规则都要足够特异。用 "nginx" 这种到处都有的特征去推断入口毫无意义,
// 只会凭空造出一堆不存在的路径, 反而把请求预算浪费掉。
var signatures = []Signature{
	{
		Tech:   "WSO2",
		BodyRe: mustRe(`"fault"\s*:\s*\{\s*"code"|<am:fault|wso2carbon|WSO2 Carbon`),
		Why:    "响应体是 WSO2 的标准 fault 结构",
	},
	{Tech: "WSO2", Header: "Server", HeaderRe: mustRe(`(?i)wso2`), Why: "Server 头声明 WSO2"},

	{
		Tech:   "SpringBoot",
		BodyRe: mustRe(`Whitelabel Error Page|"timestamp"\s*:\s*"[^"]+","status"\s*:\s*\d+,"error"`),
		Why:    "响应体是 Spring Boot 的默认错误页或错误 JSON",
	},
	{Tech: "Tomcat", Header: "Server", HeaderRe: mustRe(`(?i)apache-coyote|tomcat`), Why: "Server 头声明 Tomcat"},
	{Tech: "Tomcat", BodyRe: mustRe(`Apache Tomcat/\d|<h3>Apache Tomcat`), Why: "错误页是 Tomcat 默认样式"},

	{Tech: "WordPress", BodyRe: mustRe(`/wp-content/|/wp-includes/|wp-json`), Why: "页面引用了 wp-content 或 wp-json"},
	{Tech: "Drupal", Header: "X-Generator", HeaderRe: mustRe(`(?i)drupal`), Why: "X-Generator 头声明 Drupal"},
	{Tech: "Drupal", BodyRe: mustRe(`Drupal\.settings|/sites/default/files/|drupal-data-`), Why: "页面含 Drupal 特有标记"},

	{Tech: "Jenkins", Header: "X-Jenkins", HeaderRe: mustRe(`.`), Why: "X-Jenkins 头存在"},
	{Tech: "Keycloak", BodyRe: mustRe(`kc-form|/auth/realms/|keycloak\.js`), Why: "页面含 Keycloak 特有标记"},
	{Tech: "Liferay", Header: "Liferay-Portal", HeaderRe: mustRe(`.`), Why: "Liferay-Portal 头存在"},
	{Tech: "Grafana", BodyRe: mustRe(`grafana-app|grafanaBootData`), Why: "页面含 Grafana 启动数据"},

	{Tech: "ASPNET", Header: "X-AspNet-Version", HeaderRe: mustRe(`.`), Why: "X-AspNet-Version 头存在"},
	{Tech: "ASPNET", Header: "X-Powered-By", HeaderRe: mustRe(`(?i)asp\.net`), Why: "X-Powered-By 头声明 ASP.NET"},
	{Tech: "ASPNET", Cookie: "ASP.NET_SessionId", Why: "存在 ASP.NET 会话 Cookie"},

	{Tech: "Django", Cookie: "csrftoken", Why: "存在 Django 的 csrftoken Cookie"},
	{Tech: "Django", BodyRe: mustRe(`csrfmiddlewaretoken|DisallowedHost`), Why: "页面含 Django 特有标记"},
	{Tech: "Rails", Header: "X-Runtime", HeaderRe: mustRe(`.`), Why: "X-Runtime 头存在"},
	{Tech: "Rails", BodyRe: mustRe(`csrf-param|authenticity_token`), Why: "页面含 Rails 的 CSRF 标记"},

	{Tech: "Struts", BodyRe: mustRe(`struts|\.action["'\s>]`), Why: "页面引用了 Struts 的 action 地址"},
	{Tech: "Joomla", BodyRe: mustRe(`/media/jui/|Joomla!`), Why: "页面含 Joomla 特有标记"},
}

// Detect 从一个响应里识别技术, 返回技术名与判定依据。
func Detect(headers http.Header, body string) map[string]string {
	out := map[string]string{}
	// 正文只看前面一段。特征都在头部区域, 全文扫描既慢又容易误命中。
	if len(body) > 64<<10 {
		body = body[:64<<10]
	}

	for _, sig := range signatures {
		if _, done := out[sig.Tech]; done {
			continue
		}
		switch {
		case sig.Header != "" && sig.HeaderRe != nil:
			if v := headers.Get(sig.Header); v != "" && sig.HeaderRe.MatchString(v) {
				out[sig.Tech] = sig.Why
			}
		case sig.Cookie != "":
			for _, c := range headers.Values("Set-Cookie") {
				if strings.HasPrefix(c, sig.Cookie+"=") {
					out[sig.Tech] = sig.Why
					break
				}
			}
		case sig.BodyRe != nil:
			if sig.BodyRe.MatchString(body) {
				out[sig.Tech] = sig.Why
			}
		}
	}
	return out
}
