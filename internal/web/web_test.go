// SPDX-License-Identifier: MIT

package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/hivediff"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/report"
	"github.com/r4d1um/regwatch/internal/session"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch"
)

var t0 = time.Date(2026, 5, 4, 9, 0, 0, 0, time.UTC)

// fakeStats fills a watch.Stats the way the loop does.
func fakeStats(t *testing.T, running bool, lastTick time.Time) *watch.Stats {
	t.Helper()
	st := &watch.Stats{}
	st.Set(watch.Status{Started: t0.Add(-time.Hour), LastTick: lastTick, SourceRunning: running,
		Events: 42, WarmUps: 4, LastWarmUpSeconds: 6.4, LastWarmUpDirs: 1200, ProcessStarts: 21, Sessions: 2, Reports: 2, Errors: 1, LastError: "snapshot of HKU\\x: denied",
		LastErrorAt: t0.Add(-10 * time.Minute), ActiveSession: "20260504-085930-3", ActiveSince: t0.Add(-30 * time.Second),
		ActiveProcesses: 3, SettingsApplied: 1})
	return st
}

func newServer(t *testing.T, running bool) (*Server, http.Handler) {
	t.Helper()
	dir := t.TempDir()
	r := report.New("test", report.Session{ID: "20260504-083000-1", Rule: "setup-exe", Started: t0.Add(-30 * time.Minute),
		Ended:     t0.Add(-29 * time.Minute),
		Processes: []report.Process{{PID: 1, Image: `C:\Users\ops\Downloads\WidgetSetup.exe`}}},
		nil, []hivediff.Change{{Kind: hivediff.KeyAdded, Key: `HKLM\SOFTWARE\Contoso`}}, nil)
	if err := session.WriteReport(r, filepath.Join(dir, r.Session.ID)); err != nil {
		t.Fatal(err)
	}
	s := &Server{Version: "1.2.3", Commit: "abc123", Mode: "service", Store: settings.NewMemory(settings.Defaults()),
		Stats: fakeStats(t, running, t0.Add(-time.Second)), Log: logring.New(10, nil), ReportDir: dir,
		Now: func() time.Time { return t0 }}
	return s, s.Handler()
}

func do(t *testing.T, h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:8765"+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder, v any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
		t.Fatalf("%s: %v", w.Body, err)
	}
}

func TestHealthzAndVersion(t *testing.T) {
	_, h := newServer(t, true)
	w := do(t, h, "GET", "/healthz", "", nil)
	var hz map[string]string
	decode(t, w, &hz)
	if w.Code != 200 || hz["status"] != "ok" { // contract with scripts/Install-RegWatch.ps1
		t.Errorf("healthz %d %v", w.Code, hz)
	}
	var v map[string]string
	decode(t, do(t, h, "GET", "/version", "", nil), &v)
	if v["version"] != "1.2.3" || v["commit"] != "abc123" {
		t.Errorf("version %v", v)
	}

	_, down := newServer(t, false)
	if w := do(t, down, "GET", "/healthz", "", nil); w.Code != 503 || !strings.Contains(w.Body.String(), "not running") {
		t.Errorf("source down: %d %s", w.Code, w.Body)
	}
}

func TestHealthzStaleLoop(t *testing.T) {
	s, _ := newServer(t, true)
	s.Stats = fakeStats(t, true, t0.Add(-time.Minute))
	w := do(t, s.Handler(), "GET", "/healthz", "", nil)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "not ticked") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestMetrics(t *testing.T) {
	_, h := newServer(t, true)
	w := do(t, h, "GET", "/metrics", "", nil)
	body := w.Body.String()
	for _, want := range []string{
		`regwatch_build_info{version="1.2.3",commit="abc123"} 1`,
		"regwatch_up 1", "regwatch_events_total 42", "regwatch_reports_total 2", "regwatch_errors_total 1",
		"regwatch_reports_stored 1", "regwatch_session_active 1", "regwatch_session_active_seconds 30",
		"regwatch_session_active_processes 3", "# TYPE regwatch_sessions_total counter",
		"regwatch_folder_warm_ups_total 4", "regwatch_folder_warm_up_last_duration_seconds 6.4", "regwatch_folder_warm_up_last_folders 1200",
		"regwatch_folder_warm_up_running 0",
	} {
		if !strings.Contains(body, want+"\n") && !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Errorf("content type %q", w.Header().Get("Content-Type"))
	}
	// Every sample line has a HELP and TYPE line.
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "regwatch_") {
			t.Errorf("bad line %q", line)
		}
	}
}

func TestSettingsAPI(t *testing.T) {
	s, h := newServer(t, true)
	var doc SettingsDoc
	decode(t, do(t, h, "GET", "/api/settings", "", nil), &doc)
	if doc.Revision != 1 || len(doc.Settings.Detection) == 0 {
		t.Fatalf("get %+v", doc)
	}
	doc.Settings.Grace = settings.Duration(30 * time.Second)
	body, _ := json.Marshal(doc)
	jsonHdr := map[string]string{"Content-Type": "application/json", "Origin": "http://127.0.0.1:8765"}

	w := do(t, h, "PUT", "/api/settings", string(body), jsonHdr)
	if w.Code != 200 {
		t.Fatalf("put %d %s", w.Code, w.Body)
	}
	if cur, rev := s.Store.Get(); time.Duration(cur.Grace) != 30*time.Second || rev != 2 {
		t.Errorf("store %v rev %d", cur.Grace, rev)
	}
	if l := s.Log.Lines(); len(l) != 1 || !strings.Contains(l[0].Text, "revision 2") {
		t.Errorf("log %v", l)
	}

	// Same revision again: conflict.
	if w := do(t, h, "PUT", "/api/settings", string(body), jsonHdr); w.Code != 409 {
		t.Errorf("stale revision: %d", w.Code)
	}

	// Invalid rule: 400 with the field.
	doc.Revision = 2
	doc.Settings.Detection[3].Action = "maybe"
	body, _ = json.Marshal(doc)
	w = do(t, h, "PUT", "/api/settings", string(body), jsonHdr)
	var e apiError
	decode(t, w, &e)
	if w.Code != 400 || e.Field != "detection_rules[3]" {
		t.Errorf("invalid: %d %+v", w.Code, e)
	}

	// Bad duration text and unknown fields.
	for _, bad := range []string{
		`{"revision":2,"settings":{"grace":"soon"}}`,
		`{"revision":2,"settings":{"colour":"red"}}`,
		`{"revision":2}`,
		`not json`,
	} {
		if w := do(t, h, "PUT", "/api/settings", bad, jsonHdr); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}

	// A partial document keeps the defaults for missing fields.
	w = do(t, h, "PUT", "/api/settings", `{"revision":2,"settings":{"end_when":"roots"}}`, jsonHdr)
	if w.Code != 200 {
		t.Fatalf("partial: %d %s", w.Code, w.Body)
	}
	if cur, _ := s.Store.Get(); cur.EndWhen != "roots" || len(cur.Detection) == 0 {
		t.Errorf("partial put: %+v", cur)
	}
}

func TestWriteProtection(t *testing.T) {
	_, h := newServer(t, true)
	cases := []struct {
		name string
		host string
		hdr  map[string]string
		code int
	}{
		{"rebinding host", "evil.example:8765", map[string]string{"Content-Type": "application/json"}, http.StatusMisdirectedRequest},
		{"cross origin", "127.0.0.1:8765", map[string]string{"Content-Type": "application/json", "Origin": "http://evil.example"}, http.StatusForbidden},
		{"form post", "127.0.0.1:8765", map[string]string{"Content-Type": "text/plain"}, http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		req := httptest.NewRequest("PUT", "http://"+c.host+"/api/settings", strings.NewReader(`{"revision":0,"settings":{}}`))
		req.Host = c.host
		for k, v := range c.hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != c.code {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.code)
		}
	}
	for host, ok := range map[string]bool{"localhost:8765": true, "[::1]:8765": true, "127.0.0.1": true, "LOCALHOST": true,
		"192.168.1.20:8765": false, "regwatch.local": false} {
		if loopbackHost(host) != ok {
			t.Errorf("loopbackHost(%q) = %v", host, !ok)
		}
	}
}

func TestReportsAndFiles(t *testing.T) {
	_, h := newServer(t, true)
	var list struct {
		Reports []struct {
			ID      string `json:"id"`
			Changes int    `json:"changes"`
		} `json:"reports"`
	}
	decode(t, do(t, h, "GET", "/api/reports", "", nil), &list)
	if len(list.Reports) != 1 || list.Reports[0].ID != "20260504-083000-1" || list.Reports[0].Changes != 1 {
		t.Fatalf("list %+v", list)
	}
	w := do(t, h, "GET", "/reports/20260504-083000-1/report.html", "", nil)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "style-src 'unsafe-inline'") ||
		strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src") {
		t.Errorf("report.html %d csp %q", w.Code, w.Header().Get("Content-Security-Policy"))
	}
	w = do(t, h, "GET", "/reports/20260504-083000-1/undo.reg", "", nil)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "undo-20260504-083000-1.reg") {
		t.Errorf("undo.reg %d %v", w.Code, w.Header())
	}
	for _, p := range []string{"/reports/20260504-083000-1/settings.json", "/reports/..%5C..%5Cwindows/report.json",
		"/reports/none/report.json", "/reports/.hidden/report.html"} {
		if w := do(t, h, "GET", p, "", nil); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestStatusAndUI(t *testing.T) {
	_, h := newServer(t, true)
	var st StatusResponse
	decode(t, do(t, h, "GET", "/api/status", "", nil), &st)
	if !st.Healthy || st.StoredReports != 1 || st.Mode != "service" || st.ActiveSession == "" || st.SettingsRevision != 1 {
		t.Errorf("status %+v", st)
	}

	w := do(t, h, "GET", "/", "", nil)
	csp := w.Header().Get("Content-Security-Policy")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>RegWatch</title>") || !strings.Contains(csp, "script-src 'self'") ||
		strings.Contains(csp, "unsafe") {
		t.Errorf("index %d csp %q", w.Code, csp)
	}
	for _, f := range []string{"app.js", "app.css", "theme.js", "icon.svg"} {
		w := do(t, h, "GET", "/static/"+f, "", nil)
		if w.Code != 200 || w.Body.Len() == 0 {
			t.Errorf("%s: %d", f, w.Code)
		}
	}
	if w := do(t, h, "GET", "/nope", "", nil); w.Code != 404 {
		t.Errorf("unknown path: %d", w.Code)
	}
}

// The UI must not load anything from other servers (GDPR) and must not
// contain inline scripts, styles or handlers (CSP).
func TestStaticFilesSelfContained(t *testing.T) {
	for _, f := range []string{"index.html", "app.js", "app.css", "theme.js"} {
		fh, err := static.Open("static/" + f)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(fh)
		fh.Close()
		s := string(b)
		for _, bad := range []string{"http://", "https://", "//cdn", "fonts.googleapis"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", f, bad)
			}
		}
		if f == "index.html" {
			for _, bad := range []string{"<script>", "style=", " onclick=", " onload="} {
				if strings.Contains(s, bad) {
					t.Errorf("index.html contains inline %q", bad)
				}
			}
		}
	}
}
