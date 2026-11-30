package verify

import (
	"strconv"
	"testing"
)

// 浏览器缓存必须有上限 (长扫描里缓存只增不减, 会把临时目录所在的盘占满);
// 上限取值不能小于实测的常见用量, 否则等于变相关了缓存、让目标站多吃请求。
func TestBrowserFlagsCapTheCachesAndOwnTheProfileDir(t *testing.T) {
	flags := extraBrowserFlags(`C:\tmp\chromedp-runnerX`)
	if flags["user-data-dir"] != `C:\tmp\chromedp-runnerX` {
		t.Errorf("用户目录要用我们建的那个 (要量它的大小、要自己清理): %v", flags["user-data-dir"])
	}
	disk, err := strconv.ParseInt(flags["disk-cache-size"].(string), 10, 64)
	if err != nil || disk < 200<<20 || disk > 1<<30 {
		t.Errorf("磁盘缓存上限 = %v, 应当在 200 MB 到 1 GB 之间", flags["disk-cache-size"])
	}
	media, err := strconv.ParseInt(flags["media-cache-size"].(string), 10, 64)
	if err != nil || media <= 0 || media > 512<<20 {
		t.Errorf("媒体缓存上限 = %v", flags["media-cache-size"])
	}
}

// 临时目录的前缀不能改: 清扫 (sweep.go) 和历史上留下的目录都认这个前缀。
func TestProfilePrefixIsChromedpsOwn(t *testing.T) {
	if profilePrefix != "chromedp-runner" {
		t.Errorf("profilePrefix = %q", profilePrefix)
	}
}
