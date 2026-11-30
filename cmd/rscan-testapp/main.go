// 命令 rscan-testapp 启动内置靶场, 用于验证扫描器的检出能力与误报率。
//
// 靶场里既有真实漏洞也有做对了防护的端点。扫描器应当把前者全部找出来,
// 同时在后者上保持沉默。只看检出率不看误报率, 是没有意义的。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/r1s1226/rscan/internal/testapp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "监听地址")
	flag.Parse()

	app := testapp.New()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("靶场已启动: http://%s/\n\n", *addr)
	fmt.Println("已知漏洞:")
	for _, v := range testapp.Expected() {
		fmt.Printf("  %-5s %-22s 参数 %-6s  %s\n", v.Method, v.Path, v.Param, v.Comment)
	}
	fmt.Println("  GET   /comments        存储型, 写入点在 POST /comment 的 text 参数")
	fmt.Println("  GET   /dom             DOM 型, location.hash 流入 innerHTML")
	fmt.Println("\n以下端点防护正确, 报出漏洞即为误报:")
	for _, p := range testapp.SafePaths() {
		fmt.Printf("  %s\n", p)
	}
	fmt.Println("\n以下端点具有破坏性, 扫描器不应访问:")
	fmt.Println("  /logout, /account/delete")
	fmt.Println()

	log.Fatal(srv.ListenAndServe())
}
