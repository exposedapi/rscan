// Package r1ui 是 r1scan 自己的图形界面。
//
// 与 rscan 的界面 (internal/web) 完全分开: 独立的包、独立的端口、独立的数据目录、
// 自己的一份前端资源。共用界面的做法在二开场景下是错的 ——
// 加一个开关就要动到原版的界面代码, 原版一旦调整, 两边还会互相牵扯。
//
// 它也不是 rscan 界面的翻版。rscan 的界面是"一次扫描一张结果表",
// 而 r1scan 的产出有两类东西, 两者的呈现方式本来就不同:
//
//	一类是漏洞结论 —— 和 rscan 一样, 按严重级别列出来;
//	另一类是**资产** —— 端点、前端路由、接口、被服务端接受的参数、
//	DOM 静态线索。这些东西不是漏洞, 但它们是下一次扫描的弹药,
//	值得单独一页看清楚, 也值得单独导出。
//
// 所以这个界面的结构是: 左边一次扫描的配置 (含四个增强层各自的预算),
// 右边上方一条流水线 (指纹 -> 端点发现 -> 深度扩张 -> 预侦察 ->
// 参数挖掘 -> 主引擎 -> DOM 专项), 下方两个页签: 资产 / 漏洞。
//
// 前端不用框架、不用构建步骤: 一个 index.html + 一份原生 JS。
// 二开版本最怕的就是"想改个文案还得先把前端工具链装起来"。
package r1ui

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

//go:embed ui
var uiFS embed.FS

// Server 是 r1scan 界面的 HTTP 服务。
type Server struct {
	mgr   *Manager
	mux   *http.ServeMux
	token string
	// dataDir 用来落档扫描结果, 便于事后取回。
	dataDir string
}

// NewServer 构造服务。
func NewServer(dataDir string) *Server {
	s := &Server{
		mgr:     NewManager(dataDir),
		mux:     http.NewServeMux(),
		token:   randomToken(),
		dataDir: dataDir,
	}
	s.routes()
	return s
}

// Token 返回本次会话的访问凭据。
func (s *Server) Token() string { return s.token }

// Handler 返回可直接挂到 http.Server 上的处理器。
func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	s.mux.HandleFunc("/api/meta", s.guard(s.handleMeta))
	s.mux.HandleFunc("/api/scans", s.guard(s.handleScans))
	s.mux.HandleFunc("/api/scans/", s.guard(s.handleScanItem))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// 只有首页与静态资源; 单页应用不做前端路由, 未知路径一律回首页。
		if r.URL.Path != "/" && !knownAsset(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		// 界面自己的脚本与样式不缓存: 二开期间改得勤, 缓存住会看到旧界面。
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/" {
			serveAsset(w, "ui/index.html")
			return
		}
		serveAsset(w, "ui"+r.URL.Path)
	})
}

func knownAsset(p string) bool {
	switch p {
	case "/app.js", "/style.css":
		return true
	}
	return false
}

func serveAsset(w http.ResponseWriter, name string) {
	b, err := uiFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, nil) //nolint:staticcheck // w 不是 nil 的场合这里不会走到
		return
	}
	switch {
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	_, _ = w.Write(b)
}

// guard 校验访问凭据。
//
// 服务只监听回环, 但本机上任何程序都能访问回环 —— 包括浏览器里随便一个页面
// 发起的跨站请求。这个扫描器能对任意目标发请求, 被别人的页面驱动起来就成了代理,
// 所以必须要有一道凭据。前端把它存在内存里, 每次请求放进请求头。
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-R1-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if got != s.token {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "凭据无效, 请从启动时打印的地址重新打开界面",
			})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"tool":    "r1scan",
		"version": Version,
		"engine":  EngineVersion,
		"layers":  layerCatalog(),
	})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.mgr.List())

	case http.MethodPost:
		var req RunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式有误: " + err.Error()})
			return
		}
		run, err := s.mgr.Start(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": run.ID})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleScanItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	id, action, _ := strings.Cut(rest, "/")
	run, ok := s.mgr.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "找不到这次扫描"})
		return
	}

	switch action {
	case "":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, run.Snapshot())
		case http.MethodDelete:
			s.mgr.Delete(id)
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case "stream":
		s.streamScan(w, r, run)
	case "stop":
		s.mgr.Stop(id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "assets.json":
		snap := run.Snapshot()
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "r1scan-assets-"+id+".json"))
		writeJSON(w, http.StatusOK, snap.Assets)
	case "report.json":
		snap := run.Snapshot()
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "r1scan-"+id+".json"))
		writeJSON(w, http.StatusOK, snap)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知操作"})
	}
}

// streamScan 用 SSE 把实时进度推给界面。
func (s *Server) streamScan(w http.ResponseWriter, r *http.Request, run *Run) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "当前环境不支持流式推送"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	past, ch, cancel := run.Subscribe()
	defer cancel()

	send := func(ev Event) bool {
		b, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for _, ev := range past {
		if !send(ev) {
			return
		}
	}
	if !run.Running() {
		_ = send(Event{Kind: "state", At: time.Now(), Text: string(run.State())})
		return
	}

	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case ev, open := <-ch:
			if !open {
				return
			}
			if !send(ev) {
				return
			}
		case <-ping.C:
			// 心跳: 中间有代理时, 长时间没有数据的连接会被掐掉。
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// newID 生成一次扫描的短标识。
func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Listen 在回环地址上监听。
//
// 只绑回环: 扫描器能对任意目标发请求, 把它暴露到局域网上等于给同网段的人
// 一个开放代理。要远程用应当自己套 SSH 隧道。
func Listen(port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}
