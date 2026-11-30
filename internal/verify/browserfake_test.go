package verify

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/r1s1226/rscan/internal/config"
)

// TestMain 让测试二进制自己兼任"假浏览器": 设了 RSCAN_FAKE_BROWSER_OUT 时, 把收到的命令行参数
// 写进那个文件就退出。用它来断言真正传给浏览器的参数, 不用起真的 Chrome。
func TestMain(m *testing.M) {
	if out := os.Getenv("RSCAN_FAKE_BROWSER_OUT"); out != "" {
		_ = os.WriteFile(out, []byte(strings.Join(os.Args[1:], "\n")), 0o644)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// 真正传给浏览器的命令行里要有: 我们自己的用户目录、缓存上限, 以及原来就有的那批参数;
// 浏览器起不来时, 我们建的用户目录不能留下。
func TestStartGenPassesTheCapsAndCleansUpWhenTheBrowserCannotStart(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	out := t.TempDir() + "/args.txt"
	t.Setenv("RSCAN_FAKE_BROWSER_OUT", out)

	cfg := config.Default()
	cfg.BrowserPath = self
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if _, err := startGen(ctx, cfg); err == nil {
		t.Fatal("假浏览器不会给出调试地址, 启动应当失败")
	}

	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("假浏览器没有被启动: %v", err)
	}
	args := string(b)
	for _, want := range []string{
		"--disk-cache-size=268435456", "--media-cache-size=67108864", "--user-data-dir=",
		"--headless", "--no-sandbox", "--ignore-certificate-errors", "--disable-sync",
		"--disable-background-networking", "--disable-extensions", "--mute-audio", "--hide-scrollbars",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("传给浏览器的参数里缺 %s:\n%s", want, args)
		}
	}

	// 启动失败之后, 用户目录 (chromedp-runner 前缀) 必须已经被删掉。
	for _, line := range strings.Split(args, "\n") {
		if dir, ok := strings.CutPrefix(line, "--user-data-dir="); ok {
			if _, err := os.Stat(dir); err == nil {
				t.Errorf("启动失败之后用户目录还在: %s", dir)
			}
			if !strings.Contains(dir, profilePrefix) {
				t.Errorf("用户目录的名字要带 %s 前缀: %s", profilePrefix, dir)
			}
		}
	}
}
