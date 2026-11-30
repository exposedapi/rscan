// Package model defines the shared data structures that flow between the scanner's layers.
package model

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ParamLocation describes where an injectable parameter sits in the request.
type ParamLocation string

const (
	LocQuery    ParamLocation = "query"     // URL query parameter
	LocForm     ParamLocation = "form"      // application/x-www-form-urlencoded form body
	LocJSON     ParamLocation = "json"      // a field in the JSON request body
	LocMulti    ParamLocation = "multipart" // multipart/form-data field
	LocHeader   ParamLocation = "header"    // request header
	LocCookie   ParamLocation = "cookie"    // Cookie
	LocPath     ParamLocation = "path"      // URL path segment
	LocFragment ParamLocation = "fragment"  // URL fragment (after #), only meaningful for DOM XSS
	// LocBrowser covers the browser-side input sources that are not on the URL: window.name,
	// document.referrer, postMessage, localStorage, cookie.
	//
	// They must not be lumped in with fragment. A report that says "parameter localStorage (fragment)"
	// contradicts itself, and taken into a bounty report the reviewer's first glance will doubt whether
	// this report understood the situation at all.
	// How controllable each of these sources is also differs, and only labelling them separately can say so.
	LocBrowser ParamLocation = "browser"
)

// BodyKind describes how the request body is encoded.
type BodyKind string

const (
	BodyNone      BodyKind = ""
	BodyForm      BodyKind = "form"
	BodyJSON      BodyKind = "json"
	BodyMultipart BodyKind = "multipart"
	BodyRaw       BodyKind = "raw"
)

// Request is a replayable description of an HTTP request.
// It is deliberately given value semantics, so it can be copied safely between workers.
type Request struct {
	Method   string
	URL      string
	Headers  http.Header
	BodyKind BodyKind
	// Form/Multipart use Params; JSON uses JSONBody; Raw uses RawBody
	Params   map[string][]string
	JSONBody string
	RawBody  []byte
}

// Clone returns a deep copy; modifying the copy does not affect the original request.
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

// InjectionPoint is one definite injection location: one parameter of one request.
type InjectionPoint struct {
	Base     *Request      // the base request carrying this parameter
	Location ParamLocation // parameter location
	Name     string        // parameter name; for LocJSON it is a JSON path, e.g. user.profile.bio
	Original string        // the parameter's original value, used to keep the business semantics
}

// ID returns the stable identity of this injection point, used for dedup and for linking to the report.
func (p *InjectionPoint) ID() string {
	return fmt.Sprintf("%s %s %s:%s", p.Base.Method, stripQuery(p.Base.URL), p.Location, p.Name)
}

func stripQuery(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

// Context is the syntactic context of the canary's reflection site in the response.
// It determines what kind of escape sequence is needed to make the payload actually execute.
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
	CtxURLAttr      Context = "url_attr"        // <a href="HERE"> the javascript: pseudo-protocol can be used
	CtxEventHandler Context = "event_handler"   // <a onclick="HERE"> already inside a JS execution context
	CtxScriptString Context = "script_string"   // <script> var a="HERE" </script>
	CtxScriptTmpl   Context = "script_template" // <script> var a=`HERE` </script>
	// CtxScriptRegex is inside a regex literal: <script> s.replace(/HERE/g,"") </script>
	//
	// It must be kept apart from bare code. What lands here is regex source, not a statement --
	// writing ;alert(1); directly only becomes part of the regex, you have to close the regex
	// with a slash first.
	// Conflating the two reports a batch of "High" findings that do not go through.
	CtxScriptRegex   Context = "script_regex"
	CtxScriptBlock   Context = "script_block"   // <script> HERE </script> bare JS context
	CtxScriptComment Context = "script_comment" // <script> // HERE </script>
	// CtxScriptData is a script block whose type is not JavaScript: <script type="application/json">HERE</script>.
	//
	// The browser does not execute this kind of block, it is only data carried down with the page.
	// Parsing it as JS goes wrong twice in a row: with no real quote inside the block the state
	// machine stays in the bare-code state all the way, and then the double slash in https:// inside
	// the JSON is taken as the start of a line comment -- the whole block (often a single line of
	// tens of KB) is therefore judged script_comment, reporting a batch of "High" findings that
	// suggest closing the comment with */, when there is no comment there at all and the code
	// will not execute either.
	// Measured on offer.cyberghostvpn.com: its <script id="serverApp-state" type="application/json">
	// produced 29 false positives in one go exactly this way.
	//
	// The only way out here is the same as in the other RCDATA regions: close the block with
	// </script> first.
	CtxScriptData Context = "script_data"
	CtxStyleBlock Context = "style_block" // <style> HERE </style>
	CtxRCDATA     Context = "rcdata"      // inside <textarea>/<title>, the tag must be closed to escape
)

// Reflection records one reflection site of the canary.
type Reflection struct {
	Context   Context
	Offset    int    // the byte offset in the response body
	TagName   string // the tag name it sits in, e.g. div/script/a
	AttrName  string // the attribute name it sits in, only valid for attribute contexts
	Quote     byte   // the quote type of the attribute it sits in: double quote, single quote, 0 means no quote
	Snippet   string // the source snippet around the reflection site, used as evidence in the report
	CharsKept string // the special characters from the probe that were kept verbatim
}

// Severity is the severity level of a vulnerability.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// XSSKind is the vulnerability type.
type XSSKind string

const (
	KindReflected XSSKind = "reflected"
	KindStored    XSSKind = "stored"
	KindDOM       XSSKind = "dom"
)

// Confidence is the confidence. What the browser actually executed is Confirmed.
type Confidence string

const (
	ConfConfirmed Confidence = "confirmed" // it really executed in the headless browser
	ConfProbable  Confidence = "probable"  // the escape succeeded but no execution was captured
	// ConfInjectable means the harmless probe has confirmed that injection is possible here,
	// but the scanner did not send an attack payload.
	//
	// This is the verdict in the default mode. The probe contains only random letters and special
	// characters, no keywords such as alert, script, so it almost never trips a WAF. The moment a
	// real payload goes out the request signature is exposed at once; not only will it be blocked,
	// the whole source IP may also get a tightened policy, after which not even reconnaissance is
	// possible, and the chance to tune a bypass by hand is lost along with it. The payloads are
	// left for a human to fire.
	ConfInjectable Confidence = "injectable"
	ConfPossible   Confidence = "possible" // reflection only, suspicious context
)

// Finding is one vulnerability record in the final output.
type Finding struct {
	ID         string        `json:"id"`
	Kind       XSSKind       `json:"kind"`
	Severity   Severity      `json:"severity"`
	Confidence Confidence    `json:"confidence"`
	URL        string        `json:"url"` // the URL the injection point is on
	Method     string        `json:"method"`
	Location   ParamLocation `json:"location"`
	Param      string        `json:"param"`
	Payload    string        `json:"payload"` // the payload actually sent; empty in reconnaissance mode
	Context    Context       `json:"context"`
	Evidence   string        `json:"evidence"` // the evidence snippet from the response

	// ---- reconnaissance results: all obtained from harmless probes, without depending on sending any attack payload ----

	// Kept is the special characters that survived verbatim at this position.
	Kept string `json:"kept_chars,omitempty"`
	// Filtered describes what each filtered or encoded character turned into.
	Filtered string `json:"filtered_chars,omitempty"`
	// Reflections is how many times this parameter is reflected in the response.
	Reflections int `json:"reflections,omitempty"`
	// Suggested is the payloads suggested for manual verification. The scanner did not send them,
	// they are listed so that whoever takes over does not have to analyse the context from scratch.
	Suggested []string `json:"suggested_payloads,omitempty"`
	// ProbeURL is a URL that can be opened directly and shows where the probe is reflected, which makes a manual handover easier.
	ProbeURL string `json:"probe_url,omitempty"`

	TriggerURL string `json:"trigger_url"` // Stored: the page that actually triggers it
	// FinalURL is the URL the browser actually ended up at after following the redirects.
	//
	// It must be recorded separately: the report writes down the URL we requested, while the target
	// may 301 somewhere else.
	// Measured: an article on blogs.bing.com 301'd to azure.microsoft.com, the data flow was
	// observed on the latter, yet the report said the former -- taking that to a bounty files it
	// against the wrong project.
	// It only has a value when the hop went to a different host, empty for the same host.
	FinalURL string `json:"final_url,omitempty"`
	// Bypassed means this one went through with a bypass form, while the plain form was blocked by the WAF.
	// This must go into the report: it shows the WAF is indeed working, but it cannot stop a slightly mutated payload.
	Bypassed    bool      `json:"bypassed_waf,omitempty"`
	DOMSink     string    `json:"dom_sink,omitempty"`
	DOMSource   string    `json:"dom_source,omitempty"`
	CURL        string    `json:"curl"` // a curl command that reproduces it directly
	DetectedAt  time.Time `json:"detected_at"`
	Remediation string    `json:"remediation"`
}

// FindingKey is used for dedup across stages: the same parameter in the same context is reported only once.
func (f *Finding) FindingKey() string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s", f.Kind, f.Method, stripQuery(f.URL), f.Location, f.Param, f.Context)
}

// SortFindings sorts by severity level and confidence, putting what should be looked at first at the front.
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
