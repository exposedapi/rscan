package verify

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// waitProcessExit 等一个进程退出, 最多等 max。返回它是否已经退出。
//
// 浏览器进程被取消上下文之后要过一会儿才真的消失; 进程还在时去删它的用户目录,
// 文件被占用 (Windows) 删不掉。用轮询而不是 os.Process.Wait: 进程对象属于 chromedp,
// 它自己已经在 Wait 了, 再 Wait 一次是未定义行为。
func waitProcessExit(pid int, max time.Duration) bool {
	if pid <= 0 {
		return true
	}
	deadline := time.Now().Add(max)
	for {
		if !pidAlive(pid) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// removeDirRetry 删一个目录, 删不掉 (文件刚被释放、杀毒软件正在扫) 就隔一会儿再试。
// 最终删不掉也不报错: 留下的由下一次 SweepStaleProfiles 收拾。
func removeDirRetry(dir string) {
	if dir == "" {
		return
	}
	for i := 0; i < 6; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// dirSizeCap 是量目录大小时最多看多少个条目。浏览器缓存里文件很多,
// 量大小不能变成一次长时间的遍历; 看不完就按已看到的算, 只会偏小 (更晚回收), 不会误回收。
const dirSizeCap = 60000

// dirSize 估算一个目录占多少字节 (最多遍历 dirSizeCap 个条目)。
func dirSize(dir string) int64 {
	if dir == "" {
		return 0
	}
	var total int64
	seen := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		seen++
		if seen > dirSizeCap {
			return filepath.SkipAll
		}
		if !d.IsDir() {
			if info, e := d.Info(); e == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}
