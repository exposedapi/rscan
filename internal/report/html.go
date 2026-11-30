package report

import (
	"html/template"
	"os"

	"github.com/r1s1226/rscan/internal/model"
)

// WriteHTML 输出自包含的 HTML 报告, 单文件即可分发给研发团队。
//
// 模板用 html/template 而不是字符串拼接, 因为报告里要展示的恰恰是
// XSS payload 原文。用 text/template 或手工拼接的话, 这份报告自己就会被
// 它所报告的 payload 打穿 —— 安全工具出这种问题是很难看的。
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
