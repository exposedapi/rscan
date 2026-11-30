package crawler

import (
	"sort"
	"strings"
)

// Scoring how closely a parameter name relates to XSS.
//
// Why score at all: the number of endpoints in the archives far exceeds the
// budget, so a large batch inevitably has to be dropped. Measured on one
// research site, 2159 distinct endpoints were merged out, and a quota of 800
// can keep only a third of them. Inside the "with parameters" tier the order
// used to be lexicographic -- which amounts to random sampling: which 800
// survive depends entirely on the first letter of the parameter name.
//
// Scoring adds no requests at all, it only spends the same quota on the
// endpoints more likely to have a reflection. This is purely an improvement in
// ordering, the total number dropped does not change by one.
const (
	scoreEcho     = 6 // the value is almost certain to be printed onto the page
	scoreURL      = 5 // the value goes into href/src/a redirect, raw material for URL-attribute vulnerabilities
	scoreTemplate = 4 // the value is often dropped into a template or into front-end rendering
	scoreWeak     = 1 // having a parameter is always better than having none
)

// echoParams are the parameter names whose values almost inevitably appear in
// the response.
//
// Search terms, keywords, messages, titles and the like: the application cannot
// work without displaying them, so the probability of a reflection is extremely
// high -- and with no reflection there is no Reflected XSS to speak of.
var echoParams = map[string]int{
	"q": scoreEcho, "query": scoreEcho, "search": scoreEcho, "keyword": scoreEcho,
	"keywords": scoreEcho, "s": scoreEcho, "wd": scoreEcho, "kw": scoreEcho,
	"term": scoreEcho, "text": scoreEcho, "msg": scoreEcho, "message": scoreEcho,
	"title": scoreEcho, "name": scoreEcho, "comment": scoreEcho, "content": scoreEcho,
	"error": scoreEcho, "err": scoreEcho, "info": scoreEcho, "tip": scoreEcho,
	"desc": scoreEcho, "description": scoreEcho, "label": scoreEcho,
}

// urlParams are the parameter names whose values are used as a URL.
//
// They lead to the URL-attribute context and to redirect sinks, which is another
// independent exploitation path.
var urlParams = map[string]int{
	"url": scoreURL, "uri": scoreURL, "redirect": scoreURL, "redirect_uri": scoreURL,
	"redirecturl": scoreURL, "next": scoreURL, "return": scoreURL, "returnurl": scoreURL,
	"returnto": scoreURL, "goto": scoreURL, "target": scoreURL, "dest": scoreURL,
	"destination": scoreURL, "continue": scoreURL, "back": scoreURL, "from": scoreURL,
	"jump": scoreURL, "jumpurl": scoreURL, "link": scoreURL, "src": scoreURL,
	"href": scoreURL, "callback": scoreURL, "cb": scoreURL, "jsonp": scoreURL,
	"referer": scoreURL, "referrer": scoreURL, "openerurl": scoreURL,
}

// templateParams are the parameter names whose values are often handed to a
// template or to front-end rendering.
var templateParams = map[string]int{
	"lang": scoreTemplate, "locale": scoreTemplate, "theme": scoreTemplate,
	"view": scoreTemplate, "tpl": scoreTemplate, "template": scoreTemplate,
	"tab": scoreTemplate, "page": scoreTemplate, "type": scoreTemplate,
	"mode": scoreTemplate, "style": scoreTemplate, "format": scoreTemplate,
	"sort": scoreTemplate, "filter": scoreTemplate, "category": scoreTemplate,
	"user": scoreTemplate, "username": scoreTemplate, "email": scoreTemplate,
}

// paramScore scores a single parameter name.
//
// A name that cannot be recognised gets scoreWeak rather than 0: a parameter
// name a site invented for itself (centerLatitude and the like) can be reflected
// just as well -- the real vulnerability the user asked about in the first place
// was a name of exactly that kind. The lists are only used to move names
// forward, never to kick them out.
func paramScore(name string) int {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return 0
	}
	if v, ok := echoParams[n]; ok {
		return v
	}
	if v, ok := urlParams[n]; ok {
		return v
	}
	if v, ok := templateParams[n]; ok {
		return v
	}
	// Suffixes count too: compound names such as returnUrl, backUrl, imgSrc are
	// very common.
	// A slice rather than a map, so iteration order cannot affect the result --
	// the same name must get the same score every time.
	for _, suf := range []string{"url", "uri", "link", "src", "href", "redirect", "callback"} {
		if len(n) > len(suf) && strings.HasSuffix(n, suf) {
			return scoreURL
		}
	}
	return scoreWeak
}

// endpointScore gives one endpoint's whole parameter set a single overall score.
//
// It takes the highest score rather than the sum: an endpoint with ten
// irrelevant parameters should not rank ahead of the one carrying q. The
// parameter count serves only as the secondary criterion when scores tie.
func endpointScore(names []string) int {
	best := 0
	for _, n := range names {
		if s := paramScore(n); s > best {
			best = s
		}
	}
	return best
}

// KnownParamNames returns every parameter name in the three static lists
// (reflection, URL, template), sorted.
// They are the source of the "recognisable high-value names" in the first place,
// and parallel DOM mode uses them as the keep-list for fragment probes.
func KnownParamNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range []map[string]int{echoParams, urlParams, templateParams} {
		for n := range m {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	sort.Strings(out)
	return out
}
