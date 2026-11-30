package verify

import "github.com/r1s1226/rscan/internal/block"

// VisitResult is the complete result of one page visit.
type VisitResult struct {
	Hits    []Hit
	Title   string
	BodyLen int
	URL     string
	// Blocked means this page looks like a block page returned by the WAF, not the target
	// application itself.
	Blocked bool
	// Framework is the front-end template framework the page uses; empty means none was detected.
	Framework string
	// Polluted means our marker turned up on the page's Object.prototype,
	// in other words prototype chain pollution holds.
	Polluted bool
	// PollutedBy is the URL of the script that actually wrote to Object.prototype, empty when it cannot be obtained.
	PollutedBy string
	// Libs are the front-end libraries the page loaded and their versions.
	//
	// The version is the precondition for judging "whether there is a known exploitable construct":
	// for one and the same jQuery, 3.2.1 and 3.5.0 differ completely in exploitability.
	Libs []LibVersion
	// TemplateEval means the result of a template expression being evaluated turned up in the page,
	// in other words the evidence that client-side template injection holds.
	TemplateEval bool
}

// Sinks returns the sink events the taint reached.
func (r VisitResult) Sinks() []Hit { return Sinks(r.Hits) }

// LooksBlocked judges whether a response came from the WAF rather than from the target application.
func LooksBlocked(title, body string, bodyLen int) bool {
	return block.Looks(title, body, bodyLen)
}
