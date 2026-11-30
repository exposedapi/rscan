// Package fingerprint identifies the technology a target uses from the characteristics of its
// responses, and gives the entries that technology is known to expose.
//
// This is a different thing from brute-forcing paths blindly. Some hosts have no crawlable
// content at all: the root path returns a JSON error, with no link, form or script of any kind,
// and the crawler stops dead right there. But that error response is itself the evidence --
// it is the standard output format of some product. Once the product has been recognised,
// looking at which endpoints it is known to expose is a well-founded inference, not an
// exhaustive sweep.
//
// The criterion is paths written down in the product's documentation and in public material,
// a dozen or so per product rather than a wordlist of tens of thousands.
package fingerprint

import (
	"net/http"
	"regexp"
	"strings"
)

// Entry is one known entry: a path plus the parameters that path commonly takes.
type Entry struct {
	Path   string
	Params []string
}

// Signature is one piece of evidence that identifies a product.
type Signature struct {
	Tech string
	// When Header is non-empty, the match is made against the response header.
	Header   string
	HeaderRe *regexp.Regexp
	// When BodyRe is non-empty, the match is made against the response body.
	BodyRe *regexp.Regexp
	// When Cookie is non-empty, the match is made against the name inside Set-Cookie.
	Cookie string
	// Why explains what this piece of evidence is; it gets printed for the user to see.
	Why string
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// signatures are the detection rules.
//
// Every rule has to be specific enough. Inferring entries from a characteristic as ubiquitous
// as "nginx" is utterly meaningless; it would only conjure up a pile of paths that do not
// exist, and waste the request budget into the bargain.
var signatures = []Signature{
	{
		Tech:   "WSO2",
		BodyRe: mustRe(`"fault"\s*:\s*\{\s*"code"|<am:fault|wso2carbon|WSO2 Carbon`),
		Why:    "the response body is WSO2's standard fault structure",
	},
	{Tech: "WSO2", Header: "Server", HeaderRe: mustRe(`(?i)wso2`), Why: "Server header declares WSO2"},

	{
		Tech:   "SpringBoot",
		BodyRe: mustRe(`Whitelabel Error Page|"timestamp"\s*:\s*"[^"]+","status"\s*:\s*\d+,"error"`),
		Why:    "the response body is Spring Boot's default error page or error JSON",
	},
	{Tech: "Tomcat", Header: "Server", HeaderRe: mustRe(`(?i)apache-coyote|tomcat`), Why: "Server header declares Tomcat"},
	{Tech: "Tomcat", BodyRe: mustRe(`Apache Tomcat/\d|<h3>Apache Tomcat`), Why: "the error page is Tomcat's default styling"},

	{Tech: "WordPress", BodyRe: mustRe(`/wp-content/|/wp-includes/|wp-json`), Why: "the page references wp-content or wp-json"},
	{Tech: "Drupal", Header: "X-Generator", HeaderRe: mustRe(`(?i)drupal`), Why: "X-Generator header declares Drupal"},
	{Tech: "Drupal", BodyRe: mustRe(`Drupal\.settings|/sites/default/files/|drupal-data-`), Why: "the page contains Drupal-specific markers"},

	{Tech: "Jenkins", Header: "X-Jenkins", HeaderRe: mustRe(`.`), Why: "an X-Jenkins header is present"},
	{Tech: "Keycloak", BodyRe: mustRe(`kc-form|/auth/realms/|keycloak\.js`), Why: "the page contains Keycloak-specific markers"},
	{Tech: "Liferay", Header: "Liferay-Portal", HeaderRe: mustRe(`.`), Why: "a Liferay-Portal header is present"},
	{Tech: "Grafana", BodyRe: mustRe(`grafana-app|grafanaBootData`), Why: "the page contains Grafana boot data"},

	{Tech: "ASPNET", Header: "X-AspNet-Version", HeaderRe: mustRe(`.`), Why: "an X-AspNet-Version header is present"},
	{Tech: "ASPNET", Header: "X-Powered-By", HeaderRe: mustRe(`(?i)asp\.net`), Why: "X-Powered-By header declares ASP.NET"},
	{Tech: "ASPNET", Cookie: "ASP.NET_SessionId", Why: "an ASP.NET session Cookie is present"},

	{Tech: "Django", Cookie: "csrftoken", Why: "Django's csrftoken Cookie is present"},
	{Tech: "Django", BodyRe: mustRe(`csrfmiddlewaretoken|DisallowedHost`), Why: "the page contains Django-specific markers"},
	{Tech: "Rails", Header: "X-Runtime", HeaderRe: mustRe(`.`), Why: "an X-Runtime header is present"},
	{Tech: "Rails", BodyRe: mustRe(`csrf-param|authenticity_token`), Why: "the page contains Rails' CSRF markers"},

	{Tech: "Struts", BodyRe: mustRe(`struts|\.action["'\s>]`), Why: "the page references a Struts action address"},
	{Tech: "Joomla", BodyRe: mustRe(`/media/jui/|Joomla!`), Why: "the page contains Joomla-specific markers"},
}

// Detect identifies technologies from one response, returning the technology names and the
// grounds for each verdict.
func Detect(headers http.Header, body string) map[string]string {
	out := map[string]string{}
	// Only the opening stretch of the body is looked at. The characteristics all sit in the head
	// region, and scanning the whole text is both slow and prone to false matches.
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
