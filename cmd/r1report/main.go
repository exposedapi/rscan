// 命令 r1report 读一份 rscan 格式的 JSON 报告, 按类型汇总并列出非反射型的发现。
// 只是给 r1scan 做验证时用的观察工具。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

type finding struct {
	Kind       string `json:"kind"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	URL        string `json:"url"`
	Param      string `json:"param"`
	DOMSink    string `json:"dom_sink"`
	DOMSource  string `json:"dom_source"`
	Evidence   string `json:"evidence"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("用法: r1report <报告.json> [--all]")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Println("读取失败:", err)
		os.Exit(1)
	}
	var rep struct {
		Summary struct {
			Requests int64 `json:"requests"`
			Pages    int   `json:"pages"`
			Points   int   `json:"injection_points"`
		} `json:"summary"`
		Findings []finding `json:"findings"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		fmt.Println("解析失败:", err)
		os.Exit(1)
	}
	fmt.Printf("请求 %d, 页面 %d, 注入点 %d, 发现 %d\n",
		rep.Summary.Requests, rep.Summary.Pages, rep.Summary.Points, len(rep.Findings))

	byKind := map[string]int{}
	for _, f := range rep.Findings {
		byKind[f.Kind+"/"+f.Confidence]++
	}
	keys := make([]string, 0, len(byKind))
	for k := range byKind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("  %-30s %d\n", k, byKind[k])
	}

	all := len(os.Args) > 2 && os.Args[2] == "--all"
	fmt.Println("--- 非反射型发现 ---")
	n := 0
	for _, f := range rep.Findings {
		if f.Kind == "reflected" && !all {
			continue
		}
		n++
		ev := f.Evidence
		if len(ev) > 90 {
			ev = ev[:90]
		}
		fmt.Printf("  [%s/%s] %-22s -> %-22s %s\n", f.Confidence, f.Severity,
			f.DOMSource, f.DOMSink, f.URL)
		if ev != "" {
			fmt.Printf("        %s\n", ev)
		}
	}
	if n == 0 {
		fmt.Println("  （无）")
	}
}
