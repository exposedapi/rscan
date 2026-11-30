package web

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/pprof"
	"strings"
	"time"

	"github.com/r1s1226/rscan/internal/report"
)

//go:embed ui
var uiFS embed.FS

// Server is the HTTP service of the local web UI.
type Server struct {
	mgr *Manager
	mux *http.ServeMux
	// token keeps out requests from other programs on the same machine.
	//
	// The service only listens on the loopback address, but any program on this machine can
	// reach loopback -- including a cross-site request made by just any page in the browser.
	// The scanner can send requests to any target, so once another page drives it, it becomes
	// a proxy; there must therefore be a credential in the way.
	token string
}

// NewServer constructs the service. dataDir is where the scan history records are kept.
func NewServer(dataDir string) *Server {
	s := &Server{
		mgr:   NewManager(dataDir),
		mux:   http.NewServeMux(),
		token: randomToken(),
	}
	s.routes()
	return s
}

// Token returns the access credential for this session.
func (s *Server) Token() string { return s.token }

func (s *Server) routes() {
	sub, _ := fs.Sub(uiFS, "ui")
	fileServer := http.FileServer(http.FS(sub))

	s.mux.HandleFunc("/api/scans", s.guard(s.handleScans))
	s.mux.HandleFunc("/api/scans/", s.guard(s.handleScanItem))
	s.mux.HandleFunc("/api/meta", s.guard(s.handleMeta))

	// pprof sits behind the same credential.
	//
	// The scanner is a long-running process, and once memory grows there is nothing to look at
	// and nothing left but guesswork -- which is exactly why this could not be tracked down
	// before. With these few endpoints, "what has actually piled up on the heap" becomes a
	// single command to answer:
	//
	//   go tool pprof http://127.0.0.1:7317/debug/pprof/heap?token=<credential>
	//   go tool pprof http://127.0.0.1:7317/debug/pprof/goroutine?token=<credential>
	//
	// It must go through guard: a memory snapshot of the process holds response bodies that
	// were scanned and cookies, and just any page on this machine must not be able to take
	// them away.
	s.mux.HandleFunc("/debug/pprof/", s.guard(pprof.Index))
	s.mux.HandleFunc("/debug/pprof/cmdline", s.guard(pprof.Cmdline))
	s.mux.HandleFunc("/debug/pprof/profile", s.guard(pprof.Profile))
	s.mux.HandleFunc("/debug/pprof/symbol", s.guard(pprof.Symbol))
	s.mux.HandleFunc("/debug/pprof/trace", s.guard(pprof.Trace))

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Single-page application: every unknown path goes back to the home page, where the
		// front-end router takes over.
		if r.URL.Path != "/" && !strings.Contains(r.URL.Path, ".") {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) Handler() http.Handler { return s.mux }

// guard verifies the access credential.
//
// When the browser opens the UI the address carries the credential; the front end stores it and
// then puts it into the request header.
// This way another page on this machine cannot drive the scanner even if it knows the port.
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("X-Rscan-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if got != s.token {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the credential is invalid, reopen the UI from the address printed at startup"})
			return
		}
		// The UI and the service live in the same process, there is no cross-site use case, so
		// cross-site reads are never allowed.
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": report.Version,
	})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list := s.mgr.List()
		out := make([]map[string]any, 0, len(list))
		for _, sc := range list {
			snap := sc.Snapshot()
			out = append(out, map[string]any{
				"id": snap.ID, "target": snap.Target, "state": snap.State,
				"started": snap.Started, "finished": snap.Finished,
				"findings": len(snap.Findings), "summary": listSummary(snap.Summary),
				"severity": countSeverity(snap),
			})
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost:
		var req ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the request format is wrong: " + err.Error()})
			return
		}
		sc, err := s.mgr.Start(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": sc.ID})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleScanItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	id, action, _ := strings.Cut(rest, "/")
	sc, ok := s.mgr.Get(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "cannot find this scan"})
		return
	}

	switch action {
	case "":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, sc.Snapshot())
		case http.MethodDelete:
			s.mgr.Delete(id)
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case "stream":
		s.streamScan(w, r, sc)
	case "stop":
		s.mgr.Stop(id)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "report.json":
		writeJSON(w, http.StatusOK, sc.Snapshot())
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
	}
}

// streamScan pushes live progress to the UI over SSE.
func (s *Server) streamScan(w http.ResponseWriter, r *http.Request, sc *Scan) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "the current environment does not support streaming pushes"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	past, ch, cancel := sc.Subscribe()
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

	// When the scan has already finished, close the line once the past events have been sent,
	// there is no need to keep it hanging.
	snap := sc.Snapshot()
	if snap.State != StateRunning {
		_ = send(Event{Kind: "state", At: time.Now(), Text: string(snap.State)})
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
			// Heartbeat: when there is a proxy in between, a connection with no data for a long
			// time gets cut off.
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func countSeverity(s *Scan) map[string]int {
	out := map[string]int{}
	for _, f := range s.Findings {
		out[string(f.Severity)]++
	}
	return out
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

func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// Listen listens on the loopback address.
//
// Loopback only: the scanner can send requests to any target, so exposing it on the local network
// is the same as handing everyone on the same segment an open proxy. To use it remotely you should
// put an SSH tunnel around it yourself, rather than leaving the port wide open.
func Listen(port int) (net.Listener, error) {
	return net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
}

// listSummary is the summary in the list endpoint: it drops the crawl ledger (Diagnostics).
//
// The ledger is a few KB, and returning dozens to hundreds of history records together would send
// a few hundred KB extra every time the list is opened; the list only uses those few numbers,
// pages and injection points, and the ledger is fetched from the detail endpoint of a single scan.
func listSummary(s *report.Summary) *report.Summary {
	if s == nil || s.Diagnostics == nil {
		return s
	}
	c := *s
	c.Diagnostics = nil
	return &c
}
