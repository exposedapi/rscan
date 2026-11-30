package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/r1s1226/rscan/internal/verify"
	"github.com/r1s1226/rscan/internal/web"
	"github.com/spf13/cobra"
)

// newServeCmd 返回启动本地 Web 界面的子命令。
func newServeCmd() *cobra.Command {
	var port int
	var noOpen bool
	var dataDir string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "启动本地 Web 界面",
		Long: "在本机启动 rscan 的图形界面。\n\n" +
			"扫描始终在这台机器上运行, 请求从你自己的 IP 发出 ——\n" +
			"赏金项目常要求登记扫描来源 IP, 这一点托管式扫描做不到。\n\n" +
			"服务只监听回环地址。要在别的机器上用, 请自己套一层 SSH 隧道,\n" +
			"不要把端口直接敞开: 扫描器能对任意目标发请求, 暴露出去等于开了个代理。",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if dataDir == "" {
				dataDir = defaultDataDir()
			}
			srv := web.NewServer(dataDir)

			// 以前被强行结束的扫描会在系统临时目录里留下浏览器用户目录 (每个几百 MB),
			// 攒多了能把 C 盘占满。启动时后台清掉没有浏览器占用的, 不拖慢启动。
			go func() {
				if n := verify.SweepStaleProfiles(); n > 0 {
					fmt.Fprintf(os.Stderr, "已清理 %d 个残留的浏览器临时目录\n", n)
				}
			}()

			ln, err := web.Listen(port)
			if err != nil {
				return fmt.Errorf("监听 %d 端口失败: %w", port, err)
			}
			addr := fmt.Sprintf("http://127.0.0.1:%d/?token=%s",
				ln.Addr().(*net.TCPAddr).Port, srv.Token())

			fmt.Fprintf(os.Stderr, "rscan 界面已启动\n\n  %s\n\n", addr)
			fmt.Fprintf(os.Stderr, "数据目录: %s\n", dataDir)
			fmt.Fprintf(os.Stderr, "内存上限: %s (--mem-limit 可调)\n", formatSize(memLimitInEffect))
			fmt.Fprintf(os.Stderr, "按 Ctrl+C 结束。\n\n")

			if !noOpen {
				// 打不开浏览器不是致命问题, 地址已经印在上面了。
				go func() {
					time.Sleep(200 * time.Millisecond)
					_ = openBrowser(addr)
				}()
			}

			hs := &http.Server{
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			return hs.Serve(ln)
		},
	}
	cmd.Flags().IntVar(&port, "port", 7317, "监听端口, 0 表示自动挑一个")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "不自动打开浏览器")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "历史与授权的存放目录")
	return cmd
}

// defaultDataDir 返回放历史扫描和授权信息的目录。
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "rscan")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".rscan"
	}
	return filepath.Join(home, ".rscan")
}

// openBrowser 尽力打开系统默认浏览器。
func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
