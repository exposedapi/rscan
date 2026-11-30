//go:build windows

package verify

import (
	"os"
	"time"
)

// claimForRemoval 判断一个临时用户目录是否没人在用, 没人用就把它"认领"下来 (改名) 并返回新路径。
//
// Windows 上有个可靠的判据: 目录里只要有任何文件被别的进程打开着, 整个目录就改不了名
// (浏览器的缓存文件、lockfile 运行期间一直开着)。改名成功就说明没人占用, 并且同时完成了认领 ——
// 两个进程同时清扫同一个目录时只有一个改名能成功。
// 用改名而不是"尝试删除": 删除会把正在运行的浏览器的缓存删掉一半。
func claimForRemoval(path string, _ func() time.Time) (string, bool) {
	claimed := path + ".rscan-sweep"
	if err := os.Rename(path, claimed); err != nil {
		return "", false
	}
	return claimed, true
}
