package crawler

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// 量一下绝对地址挖掘到底多出多少东西。RSCAN_FX 指向真实脚本/页面目录。
func TestMeasureAbsURL(t *testing.T) {
	dir := os.Getenv("RSCAN_FX")
	if dir == "" {
		t.Skip("没给 RSCAN_FX")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	oldP, newP, oldE, newE := 0, 0, 0, 0
	for _, fp := range files {
		b, err := os.ReadFile(fp)
		if err != nil || len(b) == 0 {
			continue
		}
		js := string(b)
		op := MinePaths(js)
		oe := MineEndpoints(js)
		np := MineAbsURLs(js)
		ne := MineAbsEndpoints(js)
		oldP += len(op)
		newP += len(np)
		oldE += len(oe)
		newE += len(ne)
		if len(np) == 0 && len(ne) == 0 {
			continue
		}
		t.Logf("%-24s 路径 %3d +%3d   端点 %2d +%2d", filepath.Base(fp), len(op), len(np), len(oe), len(ne))
		var ps []string
		for _, e := range ne {
			ps = append(ps, e.Path+"  "+join(e.Params))
		}
		sort.Strings(ps)
		for _, p := range ps {
			t.Logf("      端点: %s", p)
		}
	}
	t.Logf("合计: 路径 %d -> %d (+%d)   端点 %d -> %d (+%d)", oldP, oldP+newP, newP, oldE, oldE+newE, newE)
}

func join(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}
