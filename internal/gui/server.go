//go:build windows

// File: internal/gui/server.go
// Purpose: Serves the embedded single-page Web UI and loopback-only X-WfpVPN-Token
// authenticated JSON control API for managing the VPN engine.

package gui

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/local/wfp-vpn/internal/classifier"
	"github.com/local/wfp-vpn/internal/engine"
)

//go:embed ui/index.html
var uiFS embed.FS

// ProcessSummary summarizes a running user executable with active sockets.
type ProcessSummary struct {
	ExePath     string `json:"exePath"`
	BaseName    string `json:"baseName"`
	SocketCount int    `json:"socketCount"`
}

// Server serves the embedded local web/app UI and JSON API for Engine control.
type Server struct {
	eng               *engine.Engine
	token             string
	defaultConfigPath string
	mux               *http.ServeMux
}

// NewServer creates a GUI server bound to eng with a random per-session token.
func NewServer(eng *engine.Engine, defaultConfigPath string) (*Server, error) {
	if eng == nil {
		return nil, errors.New("gui.NewServer: engine is nil")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}
	s := &Server{
		eng:               eng,
		token:             hex.EncodeToString(raw[:]),
		defaultConfigPath: defaultConfigPath,
		mux:               http.NewServeMux(),
	}
	s.routes()
	return s, nil
}

// Token returns the session token required by /api/* endpoints.
func (s *Server) Token() string {
	return s.token
}

// Handler returns the configured HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/init", s.withAuth(s.handleInit))
	s.mux.HandleFunc("/api/status", s.withAuth(s.handleStatus))
	s.mux.HandleFunc("/api/logs", s.withAuth(s.handleLogs))
	s.mux.HandleFunc("/api/processes", s.withAuth(s.handleProcesses))
	s.mux.HandleFunc("/api/config", s.withAuth(s.handleConfig))
	s.mux.HandleFunc("/api/start", s.withAuth(s.handleStart))
	s.mux.HandleFunc("/api/stop", s.withAuth(s.handleStop))
	s.mux.HandleFunc("/api/selftest", s.withAuth(s.handleSelfTest))
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-WfpVPN-Token") != s.token {
			writeJSONError(w, http.StatusUnauthorized, "missing or invalid X-WfpVPN-Token")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "ui missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"defaultConfigPath": s.defaultConfigPath,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": s.eng.Logs(),
	})
}

func (s *Server) handleProcesses(w http.ResponseWriter, r *http.Request) {
	flows, err := classifier.ListActiveFlows(true)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	matcher := classifier.NewAppMatcher(classifier.MatcherConfig{ExcludeSelf: true})
	byExe := make(map[string]*ProcessSummary)
	for _, f := range flows {
		if f.PID <= 4 {
			continue
		}
		_, info := matcher.MatchPID(f.PID)
		if info.ExePath == "" {
			continue
		}
		key := strings.ToLower(info.ExePath)
		if cur, ok := byExe[key]; ok {
			cur.SocketCount++
		} else {
			byExe[key] = &ProcessSummary{
				ExePath:     info.ExePath,
				BaseName:    info.BaseName,
				SocketCount: 1,
			}
		}
	}
	list := make([]ProcessSummary, 0, len(byExe))
	for _, v := range byExe {
		list = append(list, *v)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].SocketCount != list[j].SocketCount {
			return list[i].SocketCount > list[j].SocketCount
		}
		return list[i].BaseName < list[j].BaseName
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"processes": list,
	})
}

func safeConfigPath(raw string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(raw))
	if clean == "" || clean == "." {
		return "", errors.New("empty config path")
	}
	if !strings.HasSuffix(strings.ToLower(clean), ".conf") && !strings.HasSuffix(strings.ToLower(clean), ".conf.example") {
		return "", errors.New("config path must end with .conf or .conf.example")
	}
	return clean, nil
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		p, err := safeConfigPath(r.URL.Query().Get("path"))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path":    p,
			"content": string(raw),
		})
	case http.MethodPost:
		var req struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		p, err := safeConfigPath(req.Path)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := os.WriteFile(p, []byte(req.Content), 0600); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"saved": p})
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var rc engine.RunConfig
	if err := json.NewDecoder(r.Body).Decode(&rc); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.eng.Start(rc); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.eng.Stop(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Status())
}

func (s *Server) handleSelfTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var rc engine.RunConfig
	if err := json.NewDecoder(r.Body).Decode(&rc); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := s.eng.RunSelfTest(ctx, rc, "https://api.ipify.org")
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// ListenAndServe binds strictly to a loopback address (default 127.0.0.1:17890) and serves until ctx closes.
func (s *Server) ListenAndServe(ctx context.Context, addr string, openWindow bool) error {
	if addr == "" {
		addr = "127.0.0.1:17890"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen addr %q: %w", addr, err)
	}
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return fmt.Errorf("GUI server must bind to loopback only, got %q", host)
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	url := fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), s.token)
	fmt.Printf("WfpVPN GUI listening at %s\n", url)

	if openWindow {
		LaunchDesktopWindow(url)
	}

	srv := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// LaunchDesktopWindow opens url in an Edge/Chrome app-mode window or falls back to default browser.
func LaunchDesktopWindow(url string) {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
		filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
	}
	for _, bin := range candidates {
		if st, err := os.Stat(bin); err == nil && !st.IsDir() {
			cmd := exec.Command(bin, "--app="+url, "--window-size=1180,820")
			if cmd.Start() == nil {
				return
			}
		}
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
