// serve.go 启动 r1scan 自己的图形界面。
//
// 界面用的是 internal/r1ui —— 一个与 rscan 的 Web 界面**完全分开**的包:
// 独立的端口、独立的数据目录、自己的一份前端资源。二开版本共用原版界面
// 是错的: 加一个开关就要动到原版代码, 原版一调整两边还会互相牵扯。
//
// 它也不是 rscan 界面的翻版。rscan 的界面是"一次扫描一张结果表",
// 而 r1scan 多出来的是**资产** (端点 / 前端路由 / 接口 / 确认可用的参数 /
// DOM 静态线索) —— 这些东西不是漏洞, 但它们是下一次扫描的弹药,
// 所以单独一页列清楚, 并且能单独导出。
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

	"github.com/spf13/cobra"

	"github.com/r1s1226/rscan/internal/r1ui"
	"github.com/r1s1226/rscan/internal/report"
	"github.com/r1s1226/rscan/internal/verify"
)

// newServeCmd 返回启动本地 Web 界面的子命令。
func newServeCmd() *cobra.Command {
	var port int
	var noOpen bool
	var dataDir string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "启动 r1scan 自己的 Web 界面",
		Long: "在本机启动 r1scan 的图形界面 (与 rscan 的界面是两套, 互不影响)。\n\n" +
			"界面按 r1scan 的流程组织: 上方一条流水线 —— 技术指纹、端点发现、\n" +
			"深度扩张、预侦察、参数挖掘、主引擎、DOM 专项 —— 每一步的实时进度\n" +
			"单独可见; 下方分两页: 资产 (这次多挖到了什么) 与漏洞。\n\n" +
			"扫描始终在这台机器上运行, 请求从你自己的 IP 发出。\n" +
			"服务只监听回环地址: 扫描器能对任意目标发请求, 把它敞开等于开了个代理。",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if dataDir == "" {
				dataDir = defaultDataDir()
			}
			srv := r1ui.NewServer(dataDir)

			// 以前被强行结束的扫描会在系统临时目录里留下浏览器用户目录 (每个几百 MB),
			// 攒多了能把 C 盘占满。启动时后台清掉没有浏览器占用的, 不拖慢启动。
			go func() {
				if n := verify.SweepStaleProfiles(); n > 0 {
					fmt.Fprintf(os.Stderr, "已清理 %d 个残留的浏览器临时目录\n", n)
				}
			}()

			ln, err := r1ui.Listen(port)
			if err != nil {
				return fmt.Errorf("监听 %d 端口失败: %w", port, err)
			}
			addr := fmt.Sprintf("http://127.0.0.1:%d/?token=%s",
				ln.Addr().(*net.TCPAddr).Port, srv.Token())

			fmt.Fprintf(os.Stderr, "r1scan 界面已启动 (v%s, 引擎 rscan v%s)\n\n  %s\n\n",
				r1ui.Version, report.Version, addr)
			fmt.Fprintf(os.Stderr, "这一套界面与 rscan 的完全分开: 端口 %d, 数据目录 %s\n",
				ln.Addr().(*net.TCPAddr).Port, dataDir)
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
	cmd.Flags().IntVar(&port, "port", 7319, "监听端口, 0 表示自动挑一个")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "不自动打开浏览器")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "历史与导出的存放目录")
	return cmd
}

// defaultDataDir 返回放历史与导出文件的目录。
//
// 与 rscan 的目录分开: 两边的历史不混在一起, 免得事后分不清
// 哪一次是 r1scan 跑的、哪一次是纯 rscan 跑的。
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "r1scan")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".r1scan"
	}
	return filepath.Join(home, ".r1scan")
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
