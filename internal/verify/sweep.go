package verify

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 浏览器临时用户目录的清扫。
//
// 无头浏览器每次启动都会在系统临时目录下建一个 chromedp-runner* 目录 (缓存、代码缓存等),
// 正常退出时会删掉。但扫描进程被强行结束 (杀进程、断电、测试超时) 时没人来删 ——
// 实测有人的盘上攒了 126 个、共 11.7 GB, C 盘因此只剩 2 GB。
// 所以每次启动服务和每次启动浏览器之前, 顺手把"没人在用"的清掉。
const (
	// profilePrefix 是 chromedp 给临时用户目录起的名字前缀。
	profilePrefix = "chromedp-runner"
	// sweepMinAge 以内新建的目录一律不动: 可能是别的扫描刚起的浏览器。
	sweepMinAge = 2 * time.Minute
	// sweepMaxDirs 一次最多处理多少个目录, sweepBudget 一次最多花多久:
	// 清扫是顺手做的事, 不能拖慢启动。剩下的下次再清。
	sweepMaxDirs = 400
	sweepBudget  = 15 * time.Second
)

// SweepStaleProfiles 清掉系统临时目录下没有浏览器在用的 chromedp-runner* 目录,
// 返回清掉了几个。只删确认没人占用的: 正在运行的浏览器 (本进程的、别的 rscan 的) 占着的目录一律跳过。
func SweepStaleProfiles() int {
	return sweepProfilesIn(os.TempDir(), time.Now)
}

func sweepProfilesIn(tmp string, now func() time.Time) int {
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return 0
	}
	deadline := now().Add(sweepBudget)
	removed, handled := 0, 0
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), profilePrefix) {
			continue
		}
		if handled >= sweepMaxDirs || now().After(deadline) {
			break
		}
		path := filepath.Join(tmp, e.Name())
		info, err := e.Info()
		if err != nil || now().Sub(info.ModTime()) < sweepMinAge {
			continue
		}
		handled++
		claimed, ok := claimForRemoval(path, now)
		if !ok {
			continue // 有浏览器占着, 或刚被改过
		}
		if err := os.RemoveAll(claimed); err == nil {
			removed++
		}
	}
	return removed
}
