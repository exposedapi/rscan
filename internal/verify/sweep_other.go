//go:build !windows

package verify

import (
	"io/fs"
	"path/filepath"
	"time"
)

// idleBeforeClaim 是非 Windows 系统上判断"没人在用"所要求的静默时长:
// 目录里最近这么久没有任何文件被改过。浏览器活着时缓存文件会不断更新。
const idleBeforeClaim = 60 * time.Minute

// claimForRemoval 判断一个临时用户目录是否没人在用。这些系统上没有 Windows 那种
// "有文件打开就改不了名"的判据, 只能看最近有没有文件被改过: 保守, 宁可少删。
func claimForRemoval(path string, now func() time.Time) (string, bool) {
	newest := time.Time{}
	seen := 0
	truncated := false
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		seen++
		if seen > dirSizeCap {
			truncated = true
			return filepath.SkipAll
		}
		if info, e := d.Info(); e == nil && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	// 没遍历完就不知道最新的修改时间, 保守起见当作有人在用。
	if truncated || now().Sub(newest) < idleBeforeClaim {
		return "", false
	}
	return path, true
}
