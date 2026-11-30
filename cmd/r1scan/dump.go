package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/r1s1226/rscan/internal/r1scan"
	"github.com/r1s1226/rscan/internal/r1scan/deepcrawl"
	"github.com/r1s1226/rscan/internal/r1scan/deepdom"
	"github.com/r1s1226/rscan/internal/r1scan/dirbrute"
	"github.com/r1s1226/rscan/internal/r1scan/paramine"
)

// additionsDump 是增强层的明细留档。
//
// 主报告走 rscan 的格式 (那一份不改), 这里额外写一份 JSON,
// 装的是新增层挖出来的全部原始素材: 端点发现命中的每一个路径、
// 挖出来的每一条前端路由和接口、每一个确认可用的参数、
// 以及 DOM 专项的静态线索。
//
// 为什么要单独留一份: 这些东西的价值不只在"这次扫到了什么",
// 还在于"下次扫同一个目标时可以直接当种子喂进去"。它们是资产,
// 不是结论 —— 混进漏洞报告里只会把真正的发现淹掉。
type additionsDump struct {
	Endpoints *dirbrute.Result    `json:"endpoint_discovery,omitempty"`
	Expand    *deepcrawl.Result   `json:"deep_expand,omitempty"`
	Params    *paramine.Result    `json:"param_mining,omitempty"`
	DOM       *deepdom.ScanResult `json:"dom_deep,omitempty"`
	Notes     []string            `json:"notes,omitempty"`
	Techs     map[string]string   `json:"fingerprints,omitempty"`
	Requests  int64               `json:"extra_requests"`
}

func writeAdditions(path string, add *r1scan.Additions) error {
	if add == nil {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	dump := additionsDump{
		Endpoints: add.Endpoints,
		Expand:    add.Expand,
		Params:    add.Params,
		DOM:       add.DOM,
		Notes:     add.Notes,
		Techs:     add.Techs,
		Requests:  add.ExtraRequests,
	}
	b, err := json.MarshalIndent(dump, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
