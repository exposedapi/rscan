package scanner

import (
	"net/url"
	"sort"
	"strings"

	"github.com/r1s1226/rscan/internal/verify"
)

// Gadget is a known exploitable construct for one front-end library over a specific version range.
//
// This is the most concrete gap between the scanner and a top-tier hunter: a character probe asks
// "did this character survive", while the hunter asks "what known techniques exist for this library
// at this version". The latter can keep going where the former concludes
// "protection holds" -- take jQuery's pair of mXSS bugs,
// where the site plainly does sanitise and a particular construct still turns back into executable code.
type Gadget struct {
	// Lib and Below: it holds when that library is below this version.
	Lib   string
	Below string
	// Sinks lists which sinks the taint has to flow into before this construct can be exploited at all.
	// Empty means it does not single out any sink.
	Sinks []string
	// ID is the public identifier (a CVE or the like), left empty when there is none.
	ID string
	// Payload is the construct for a human to verify by hand.
	Payload string
	// Why explains why it holds; the report has to spell this out.
	Why string
	// When NeedsPollution is true, this construct holds only on the precondition that the page really can have its prototype chain polluted.
	//
	// Marking it separately is necessary: for this class of construct the version alone means nothing -- the library itself has no vulnerability,
	// it is that "read an optional parameter with no default" turns into an entry point once the prototype is polluted.
	// Without that condition, one item would be reported for every single page that uses Underscore,
	// while the vast majority of them cannot be polluted at all.
	NeedsPollution bool
}

// gadgets is the table of known constructs.
//
// It only takes in entries whose "version range is clear and whose construct can be written out". Vague ones, and ones that need specific application behaviour to cooperate, are left out --
// a human cannot verify them once reported, so they would only turn into noise.
var gadgets = []Gadget{
	{
		Lib: "jQuery", Below: "3.5.0",
		Sinks:   []string{"jQuery.html", "jQuery.append", "jQuery.prepend", "jQuery.before", "jQuery.after", "jQuery.replaceWith", "jQuery.wrap", "jQuery.parseHTML"},
		ID:      "CVE-2020-11022 / CVE-2020-11023",
		Payload: "<style><style /><img src=x onerror=alert(1)>",
		Why: "before 3.5.0 htmlPrefilter rewrote the self-closing form into a tag pair, " +
			"and the rewrite happens after sanitising. So a piece of HTML the sanitiser has already judged safe " +
			"gets reassembled into an executable form when it is handed to these few jQuery methods. " +
			"The key point: sanitising on the site does not stop it, and a routine character-survival check sees even less of it.",
	},
	{
		Lib: "jQuery", Below: "3.0.0",
		Sinks:   nil,
		Payload: "$(location.hash) form: #<img src=x onerror=alert(1)>",
		Why: "before 3.0, a string passed to $() only had to begin with < (leading whitespace allowed) " +
			"to be treated as HTML and created as an element instead of as a selector. " +
			"Code that feeds location.hash and the like straight into $() can therefore be injected into directly.",
	},
	{
		Lib: "AngularJS", Below: "1.6.0",
		Sinks:   nil,
		Payload: "{{constructor.constructor('alert(1)')()}}",
		Why: "the expression sandbox before 1.6 can be escaped. Any position on the page that evaluates user input as an expression " +
			"(interpolation, ng-bind and the like) can execute code directly. After 1.6 the sandbox was removed, " +
			"and upstream stated plainly that it should never have been treated as a security boundary in the first place.",
	},
	{
		Lib: "Handlebars", Below: "4.6.0",
		Sinks:   nil,
		ID:      "CVE-2019-20920",
		Payload: "{{#with}} in a template combined with prototype property access",
		Why:     "template compilation has a prototype-chain access problem, a controllable template becomes arbitrary code execution.",
	},
	{
		Lib: "Underscore", Below: "1.13.7",
		Sinks:          nil,
		NeedsPollution: true,
		ID:             "same shape of construct as lodash CVE-2021-23337",
		Payload:        "#__proto__[variable]={a=alert(document.domain)}",
		Why: "inside _.template settings = _.defaults({}, settings, _.templateSettings), " +
			"and templateSettings has no variable key, which the caller usually does not pass either -- " +
			"so settings.variable reads the polluted value along the prototype chain, and goes verbatim into " +
			"the parameter list of new Function(settings.variable || 'obj', '_', source). " +
			"The routine ){...}// payload is stopped by V8 with Arg string terminates parameters early, " +
			"and switching to the destructuring default {a=payload} gets around it: the parameter list is legal, while the object passed in at call time " +
			"has no a property, so the default value is evaluated all the same. " +
			"What matters is that it is evaluated before the function body -- the template erroring out for lack of data does not stop the payload from having already run. " +
			"Measured on uniform.post.ch: one URL fragment is enough to execute arbitrary JS and read a 334-character cookie.",
	},
	{
		Lib: "Lodash", Below: "4.17.21",
		Sinks:          nil,
		NeedsPollution: true,
		ID:             "CVE-2021-23337",
		Payload:        "#__proto__[variable]={a=alert(document.domain)}",
		Why: "_.template splices options.variable into new Function's parameter list without validating it, " +
			"which equals arbitrary code execution when the prototype is polluted. Same construct as the Underscore entry.",
	},
	{
		Lib: "DOMPurify", Below: "2.0.17",
		Sinks:   nil,
		Payload: "depends on the version, the matching mXSS construct has to be found for the specific minor version",
		Why: "several sanitiser bypasses that have since been fixed exist inside this version range. The site uses it to defend against XSS, " +
			"so lagging behind on the version amounts to a gap in that defence -- it is worth looking up the public bypasses for that version separately.",
	},
}

// parseVersion cuts a version string into numeric segments, ignoring the pre-release marker that follows.
//
// It is handled leniently: where no number can be read it counts as 0. Version strings on real pages
// come in every form imaginable (3.2.1, 1.12.4-rc1, 2.x), and strict parsing would only throw away chances to judge for nothing.
func parseVersion(v string) []int {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	out := make([]int, 0, 3)
	for i, p := range parts {
		if i >= 3 {
			break
		}
		n := 0
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				break
			}
			n = n*10 + int(p[j]-'0')
		}
		out = append(out, n)
	}
	for len(out) < 3 {
		out = append(out, 0)
	}
	return out
}

// versionBelow decides whether got is below want.
func versionBelow(got, want string) bool {
	// Never judge at all when the version is unknown.
	//
	// Checking for the empty string alone is not enough: strings like "unknown", "latest" parse as 0.0.0,
	// and 0.0.0 is below any version number, so every construct matches -- which amounts to reporting
	// "you have a known vulnerability" against a library whose version was never read at all. Better to miss a lead
	// than to put out a report like that. So it is required to really start with a digit.
	g := strings.TrimSpace(got)
	if g == "" || g[0] < '0' || g[0] > '9' {
		return false
	}
	a, b := parseVersion(got), parseVersion(want)
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// MatchedGadget is one matched construct, carrying the version actually observed.
type MatchedGadget struct {
	Gadget
	Version string
	// Page is the page on which this library was observed.
	Page string
	// ReachedSink is the sink the taint actually reached; empty means only the version matched and no data flow has been seen yet.
	//
	// The two carry very different weight: a version match only says "there is a key here",
	// while the taint really flowing into the matching sink is what says "the lock is there too". The report must state them separately.
	ReachedSink string
}

// matchGadgets picks out the matching constructs by library name and version.
//
// polluted says whether this page really can have its prototype chain polluted. A construct that needs the pollution precondition
// only counts as a match while that is true -- otherwise every single page that uses Underscore would take an item,
// while the vast majority of them cannot be polluted, and that is pure noise.
func matchGadgets(lib, version string, polluted bool) []Gadget {
	var out []Gadget
	for _, g := range gadgets {
		if !strings.EqualFold(g.Lib, lib) {
			continue
		}
		if g.NeedsPollution && !polluted {
			continue
		}
		if versionBelow(version, g.Below) {
			out = append(out, g)
		}
	}
	return out
}

// gadgetHitsSink decides whether this construct lines up with a given sink.
func gadgetHitsSink(g Gadget, sink string) bool {
	if len(g.Sinks) == 0 {
		return false
	}
	for _, s := range g.Sinks {
		if strings.EqualFold(s, sink) {
			return true
		}
	}
	return false
}

// libSighting is one observation of "some version of some library running on some page".
type libSighting struct {
	Page, Lib, Version string
}

// noteLibs records the library versions observed on one page.
//
// It only records, it does not decide constructs here -- one class of construct (the prototype-chain pollution family) holds on the condition of
// "whether this host can be polluted", and that is only known once the pollution probe has finished running,
// which comes after this step. So the decision is deferred to report time.
//
// Version information can only be had after the browser has really run the page, which is why the collection point sits inside the DOM scan.
func (s *Scanner) noteLibs(page string, libs []verify.LibVersion) {
	if len(libs) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gadgetSeen == nil {
		s.gadgetSeen = map[string]bool{}
	}
	for _, l := range libs {
		// the same library at the same version on the same host is recorded only once. One script gets
		// referenced by dozens of pages, and without merging the report would be all duplicates.
		key := hostOnly(page) + "|" + l.Name + "|" + l.Version
		if s.gadgetSeen[key] {
			continue
		}
		s.gadgetSeen[key] = true

		// constructs that need no pollution precondition are decided on the spot -- when the taint
		// later flows into a sink it has to line up with them, and that happens after this.
		for _, g := range matchGadgets(l.Name, l.Version, false) {
			s.gadgetHits = append(s.gadgetHits, MatchedGadget{
				Gadget: g, Version: l.Version, Page: page,
			})
		}
		// those that need the pollution precondition are left to be decided at report time.
		s.libSightings = append(s.libSightings, libSighting{
			Page: page, Lib: l.Name, Version: l.Version,
		})
	}
}

// hostOnly extracts the hostname from a URL, returning the original string when it cannot.
func hostOnly(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return strings.ToLower(u.Host)
}

// noteGadgetSink lines a sink up with the constructs already matched, once the taint really flows into it.
//
// This step is where the value of the whole thing lies. Merely recognising "this page uses a vulnerable jQuery" is only a lead;
// the taint really flowing into the sink that construct requires is what says both the key and the lock are there.
func (s *Scanner) noteGadgetSink(page, sink string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.gadgetHits {
		if s.gadgetHits[i].ReachedSink != "" {
			continue
		}
		if gadgetHitsSink(s.gadgetHits[i].Gadget, sink) {
			s.gadgetHits[i].ReachedSink = sink
			s.gadgetHits[i].Page = page
		}
	}
}

// Gadgets returns the matched known constructs, with the ones that line up with a data flow first.
func (s *Scanner) Gadgets() []MatchedGadget {
	s.mu.Lock()
	defer s.mu.Unlock()

	// only now is it decided: the pollution probe has finished running, so which hosts can be polluted is known.
	out := append([]MatchedGadget(nil), s.gadgetHits...)
	for _, sight := range s.libSightings {
		if !s.pollutedHost(hostOnly(sight.Page)) {
			continue
		}
		for _, g := range matchGadgets(sight.Lib, sight.Version, true) {
			if !g.NeedsPollution {
				continue // this class was already decided in noteLibs, do not report it twice
			}
			out = append(out, MatchedGadget{
				Gadget: g, Version: sight.Version, Page: sight.Page,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].ReachedSink != "" && out[j].ReachedSink == ""
	})
	return out
}
