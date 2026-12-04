// SPDX-License-Identifier: MIT

// Package web is the service's local web UI and its machine endpoints:
// /healthz, /version, /metrics, the settings API and the report list.
//
// The UI has no login. It only answers requests whose Host header names the
// loopback interface (this blocks DNS rebinding) and refuses cross-origin
// writes; keep the listener on 127.0.0.1.
package web

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/reports"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch"
)

//go:embed static
var static embed.FS

// Server serves the UI. All fields except Log are required.
type Server struct {
	Version   string
	Commit    string
	Mode      string // "service" or "console", shown in the UI
	Store     *settings.Store
	Stats     *watch.Stats
	Log       *logring.Ring
	ReportDir string
	Now       func() time.Time
	// StaleAfter: /healthz fails when the loop has not ticked for this long
	// (default 30 s).
	StaleAfter time.Duration
	// MaxBody limits PUT bodies (default 1 MiB).
	MaxBody int64
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.StaleAfter <= 0 {
		s.StaleAfter = 30 * time.Second
	}
	if s.MaxBody <= 0 {
		s.MaxBody = 1 << 20
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /version", s.version)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /api/status", s.status)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	mux.HandleFunc("GET /api/settings/defaults", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, settings.Defaults())
	})
	mux.HandleFunc("GET /api/reports", s.listReports)
	mux.HandleFunc("GET /api/log", s.log)
	mux.HandleFunc("GET /reports/{id}/{file}", s.reportFile)

	sub, _ := fs.Sub(static, "static")
	files := http.FileServerFS(sub)
	mux.Handle("GET /static/", http.StripPrefix("/static/", files))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, sub, "index.html")
	})
	return guard(mux)
}

const uiCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// The report page is self-contained with inline styles and no scripts.
const reportCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// guard enforces the loopback Host header, same-origin writes and the
// security headers.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) {
			http.Error(w, "regwatch only answers on localhost", http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/reports/") {
			h.Set("Content-Security-Policy", reportCSP)
		} else {
			h.Set("Content-Security-Policy", uiCSP)
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

type apiError struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
}

// health returns "" when healthy, otherwise the reason.
func (s *Server) health(st watch.Status) string {
	switch {
	case st.Started.IsZero():
		return "watcher not started"
	case !st.SourceRunning:
		return "process event source is not running"
	case s.Now().Sub(st.LastTick) > s.StaleAfter:
		return fmt.Sprintf("watch loop has not ticked for %s", s.Now().Sub(st.LastTick).Round(time.Second))
	}
	return ""
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	st := s.Stats.Get()
	if reason := s.health(st); reason != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "error", "reason": reason})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "active_session": st.ActiveSession})
}

func (s *Server) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": s.Version, "commit": s.Commit, "go": runtime.Version()})
}

// StatusResponse is GET /api/status.
type StatusResponse struct {
	watch.Status
	Healthy          bool      `json:"healthy"`
	HealthReason     string    `json:"health_reason,omitempty"`
	Now              time.Time `json:"now"`
	Version          string    `json:"version"`
	Commit           string    `json:"commit,omitempty"`
	Mode             string    `json:"mode,omitempty"`
	SettingsRevision int64     `json:"settings_revision"`
	SettingsFile     string    `json:"settings_file,omitempty"`
	ReportDir        string    `json:"report_dir"`
	StoredReports    int       `json:"stored_reports"`
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	st := s.Stats.Get()
	_, rev := s.Store.Get()
	reason := s.health(st)
	writeJSON(w, http.StatusOK, StatusResponse{Status: st, Healthy: reason == "", HealthReason: reason,
		Now: s.Now().UTC(), Version: s.Version, Commit: s.Commit, Mode: s.Mode, SettingsRevision: rev,
		SettingsFile: s.Store.Path(), ReportDir: s.ReportDir, StoredReports: countReports(s.ReportDir)})
}

// countReports counts complete report directories without parsing them.
func countReports(dir string) int {
	des, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, de := range des {
		if de.IsDir() && reports.ValidID(de.Name()) {
			if _, err := os.Stat(filepath.Join(dir, de.Name(), "report.json")); err == nil {
				n++
			}
		}
	}
	return n
}

// SettingsDoc is the body of GET and PUT /api/settings.
type SettingsDoc struct {
	Revision int64             `json:"revision"`
	Settings settings.Settings `json:"settings"`
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	cur, rev := s.Store.Get()
	writeJSON(w, http.StatusOK, SettingsDoc{Revision: rev, Settings: cur})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var raw struct {
		Revision int64           `json:"revision"`
		Settings json.RawMessage `json:"settings"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "bad request body: " + err.Error()})
		return
	}
	if len(raw.Settings) == 0 {
		writeJSON(w, http.StatusBadRequest, apiError{Error: `body needs "settings"`})
		return
	}
	n, err := settings.Decode(strings.NewReader(string(raw.Settings)))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error()})
		return
	}
	rev, err := s.Store.Put(n, raw.Revision)
	var fe *settings.FieldError
	switch {
	case errors.Is(err, settings.ErrConflict):
		writeJSON(w, http.StatusConflict, apiError{Error: err.Error()})
		return
	case errors.As(err, &fe):
		writeJSON(w, http.StatusBadRequest, apiError{Error: fe.Error(), Field: fe.Field})
		return
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{Error: err.Error()})
		return
	}
	if s.Log != nil {
		s.Log.Printf("settings saved from the web UI (revision %d)", rev)
	}
	cur, _ := s.Store.Get()
	writeJSON(w, http.StatusOK, SettingsDoc{Revision: rev, Settings: cur})
}

func (s *Server) listReports(w http.ResponseWriter, _ *http.Request) {
	list, bad, err := reports.List(s.ReportDir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, apiError{Error: err.Error()})
		return
	}
	if list == nil {
		list = []reports.Entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": list, "unreadable": bad})
}

func (s *Server) log(w http.ResponseWriter, _ *http.Request) {
	lines := []logring.Line{}
	if s.Log != nil {
		lines = s.Log.Lines()
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

var reportFiles = map[string]string{
	"report.html": "text/html; charset=utf-8",
	"report.json": "application/json; charset=utf-8",
	"undo.reg":    "application/octet-stream",
	"cleanup.ps1": "application/octet-stream",
}

func (s *Server) reportFile(w http.ResponseWriter, r *http.Request) {
	id, file := r.PathValue("id"), r.PathValue("file")
	ctype, ok := reportFiles[file]
	if !ok || !reports.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	dir := filepath.Join(s.ReportDir, id)
	if _, err := os.Stat(filepath.Join(dir, "report.json")); err != nil {
		http.NotFound(w, r) // incomplete or unknown report
		return
	}
	f, err := os.Open(filepath.Join(dir, file))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", ctype)
	switch file {
	case "undo.reg":
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="undo-%s.reg"`, id))
	case "cleanup.ps1":
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cleanup-%s.ps1"`, id))
	}
	http.ServeContent(w, r, "", st.ModTime(), f)
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := s.Stats.Get()
	now := s.Now()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	m := &metricWriter{w: w}
	m.gauge("regwatch_build_info", "Version of the running binary.", 1,
		fmt.Sprintf(`version=%q,commit=%q`, s.Version, s.Commit))
	m.gauge("regwatch_up", "1 when the service is healthy.", b2f(s.health(st) == ""), "")
	m.gauge("regwatch_source_running", "1 while the process event source (ETW) runs.", b2f(st.SourceRunning), "")
	m.gauge("regwatch_start_time_seconds", "Start time of the watch loop.", unix(st.Started), "")
	m.gauge("regwatch_last_tick_age_seconds", "Seconds since the watch loop last checked for finished sessions.", age(now, st.LastTick), "")
	m.counter("regwatch_events_total", "Process events received.", st.Events)
	m.counter("regwatch_process_starts_total", "Process start events received.", st.ProcessStarts)
	m.counter("regwatch_sessions_total", "Monitored sessions begun.", st.Sessions)
	m.counter("regwatch_reports_total", "Reports written.", st.Reports)
	m.counter("regwatch_errors_total", "Errors (snapshots, reports, settings, pruning).", st.Errors)
	m.counter("regwatch_settings_applied_total", "Times the settings were (re)applied.", st.SettingsApplied)
	m.gauge("regwatch_settings_pending", "1 while saved settings wait for the running session to end.", b2f(st.SettingsPending), "")
	m.counter("regwatch_reports_pruned_total", "Reports deleted by the retention setting.", st.Pruned)
	m.gauge("regwatch_reports_stored", "Complete reports on disk.", float64(countReports(s.ReportDir)), "")
	m.gauge("regwatch_session_active", "1 while a session is monitored.", b2f(st.ActiveSession != ""), "")
	m.gauge("regwatch_session_active_seconds", "Age of the running session.", age(now, st.ActiveSince), "")
	m.gauge("regwatch_session_active_processes", "Processes in the running session.", float64(st.ActiveProcesses), "")
	m.gauge("regwatch_last_report_timestamp_seconds", "Time of the last report.", unix(st.LastReportAt), "")
	m.gauge("regwatch_last_error_timestamp_seconds", "Time of the last error.", unix(st.LastErrorAt), "")
	m.counter("regwatch_folder_warm_ups_total", "Finished background folder listings (cache warm-ups).", st.WarmUps)
	m.gauge("regwatch_folder_warm_up_running", "1 while a background folder listing runs.", b2f(st.WarmUpRunning), "")
	m.gauge("regwatch_folder_warm_up_last_timestamp_seconds", "Time the last folder warm-up finished.", unix(st.LastWarmUpAt), "")
	m.gauge("regwatch_folder_warm_up_last_duration_seconds", "How long the last folder warm-up took.", st.LastWarmUpSeconds, "")
	m.gauge("regwatch_folder_warm_up_last_folders", "Folders read by the last folder warm-up.", float64(st.LastWarmUpDirs), "")
}

type metricWriter struct{ w io.Writer }

func (m *metricWriter) gauge(name, help string, v float64, labels string) {
	if labels != "" {
		labels = "{" + labels + "}"
	}
	fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s gauge\n%s%s %g\n", name, help, name, name, labels, v)
}

func (m *metricWriter) counter(name, help string, v int64) {
	fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func unix(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.UnixMilli()) / 1000
}

func age(now, t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return now.Sub(t).Seconds()
}
