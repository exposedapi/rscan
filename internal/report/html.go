package report

import (
	"html/template"
	"os"

	"github.com/r1s1226/rscan/internal/model"
)

// WriteHTML writes a self-contained HTML report; a single file is enough to hand to the
// development team.
//
// The template goes through html/template rather than string concatenation, because what the
// report has to display is precisely the raw text of the XSS payloads. With text/template or
// hand-rolled concatenation this report would itself be popped by the very payloads it reports --
// an ugly thing for a security tool to get wrong.
func (r *Report) WriteHTML(path string) error {
	if err := ensureDir(path); err != nil {
		return err
	}
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"sev":      severityLabel,
		"kind":     kindLabel,
		"conf":     confidenceLabel,
		"ctx":      contextLabel,
		"sevClass": func(s model.Severity) string { return string(s) },
		"inc":      func(i int) int { return i + 1 },
	}).Parse(htmlTemplate)
	if err != nil {
		return err
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, r)
}
