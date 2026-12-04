// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/etw"
	"github.com/r4d1um/regwatch/internal/logring"
	"github.com/r4d1um/regwatch/internal/settings"
	"github.com/r4d1um/regwatch/internal/watch/watchtest"
)

// scriptSource plays an install (setup + child) once it is ready, then
// waits for the end like the ETW consumer.
type scriptSource struct{ ready func() }

func (s scriptSource) Run(ctx context.Context, emit func(etw.Event)) error {
	s.ready()
	now := time.Now()
	emit(watchtest.Start(now, 4120, 1, watchtest.Setup, `"`+watchtest.Setup+`" /S`))
	emit(watchtest.Start(now, 4188, 4120, `C:\Windows\System32\reg.exe`, `reg add HKLM\SOFTWARE\Contoso`))
	emit(watchtest.Stop(now, 4188))
	emit(watchtest.Stop(now, 4120))
	<-ctx.Done()
	return nil
}

// TestServeWithWebUI runs the whole console/service path on sample data:
// settings file, watcher, report, retention, and the web UI endpoints the
// install script and monitoring use.
func TestServeWithWebUI(t *testing.T) {
	data := t.TempDir()
	// A saved grace of 0 s ends the session at the next tick.
	// The sample file system has a C: drive.
	if err := os.WriteFile(filepath.Join(data, "settings.json"), []byte(`{"schema":1,"grace":"0s","folders":{"roots":["C:\\"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	addr := make(chan string, 1)
	readyCalled := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, serveConfig{
			Mode: "console", Data: data, Listen: "127.0.0.1:0",
			Log:       logring.New(100, &syncWriter{w: &logBuf}),
			Deps:      watchtest.Deps("", "", nil),
			NewSource: func(ready func()) etw.Source { return scriptSource{ready: ready} },
			Ready:     func() { close(readyCalled) },
			Listening: func(a string) { addr <- a },
		})
	}()
	base := "http://" + <-addr
	<-readyCalled

	get := func(path string, v any) int {
		t.Helper()
		res, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if v != nil {
			if err := json.Unmarshal(b, v); err != nil {
				t.Fatalf("%s: %v: %s", path, err, b)
			}
		}
		return res.StatusCode
	}

	var list struct {
		Reports []struct {
			ID   string `json:"id"`
			Rule string `json:"rule"`
			Root string `json:"root"`
		} `json:"reports"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(list.Reports) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		get("/api/reports", &list)
	}
	if len(list.Reports) != 1 || list.Reports[0].Rule != "setup-exe" || list.Reports[0].Root != watchtest.Setup {
		t.Fatalf("reports %+v", list)
	}

	var hz map[string]string
	if code := get("/healthz", &hz); code != 200 || hz["status"] != "ok" {
		t.Errorf("healthz %d %v", code, hz)
	}
	var v map[string]string
	if get("/version", &v); v["version"] != version {
		t.Errorf("version %v", v)
	}
	// The report is listed as soon as it is on disk; the counters follow
	// right after, so wait for them briefly.
	var m []byte
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		res, err := http.Get(base + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		m, _ = io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(m), "regwatch_reports_total 1\n") || time.Now().After(deadline) {
			break
		}
	}
	for _, want := range []string{"regwatch_reports_total 1", "regwatch_sessions_total 1", "regwatch_up 1", "regwatch_reports_stored 1"} {
		if !strings.Contains(string(m), want+"\n") {
			t.Errorf("metrics lack %q", want)
		}
	}
	if code := get("/reports/"+list.Reports[0].ID+"/report.html", nil); code != 200 {
		t.Errorf("report.html: %d", code)
	}
	res, err := http.Get(base + "/reports/" + list.Reports[0].ID + "/cleanup.ps1")
	if err != nil {
		t.Fatal(err)
	}
	ps, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(ps), `C:\Program Files\Contoso\Widget`) ||
		!strings.Contains(res.Header.Get("Content-Disposition"), `filename="cleanup-`+list.Reports[0].ID+`.ps1"`) {
		t.Errorf("cleanup.ps1: %d %q", res.StatusCode, res.Header.Get("Content-Disposition"))
	}

	// Change a setting through the API; it is saved to the file.
	var doc struct {
		Revision int64             `json:"revision"`
		Settings settings.Settings `json:"settings"`
	}
	get("/api/settings", &doc)
	doc.Settings.RetentionDays = 7
	body, _ := json.Marshal(doc)
	req, _ := http.NewRequest(http.MethodPut, base+"/api/settings", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("put settings: %d", res.StatusCode)
	}
	saved, _ := os.ReadFile(filepath.Join(data, "settings.json"))
	if !strings.Contains(string(saved), `"retention_days": 7`) {
		t.Errorf("settings file:\n%s", saved)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	log := logBuf.String()
	for _, want := range []string{"starting, data in", "web UI on http://127.0.0.1:", "watching process starts",
		"settings applied", "report written", "settings saved from the web UI", "stopped"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q:\n%s", want, log)
		}
	}
	if _, err := http.Get(base + "/healthz"); err == nil {
		t.Error("web UI still answers after stop")
	}
}

func TestServeInvalidSettingsFileKeepsRunning(t *testing.T) {
	data := t.TempDir()
	os.WriteFile(filepath.Join(data, "settings.json"), []byte("{broken"), 0o644)
	var logBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- serve(ctx, serveConfig{Mode: "service", Data: data, Log: logring.New(50, &syncWriter{w: &logBuf}),
			Deps:      watchtest.Deps("", "", nil),
			NewSource: func(r func()) etw.Source { return scriptSource{ready: r} }, Ready: func() { close(ready) }})
	}()
	<-ready
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logBuf.String(), "WARNING: settings file is invalid") {
		t.Errorf("log:\n%s", logBuf.String())
	}
}

func TestServePortInUse(t *testing.T) {
	ln, err := netListen()
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	err = serve(context.Background(), serveConfig{Mode: "service", Data: t.TempDir(), Listen: ln.Addr().String(),
		Log: logring.New(10, nil), NewSource: func(func()) etw.Source { return scriptSource{} }})
	if err == nil || !strings.Contains(err.Error(), "web UI") {
		t.Errorf("err = %v", err)
	}
}

func TestParseRunFlags(t *testing.T) {
	c, err := parseRunFlags([]string{"-data", "D", "-grace", "3s", "-once"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Data != "D" || !c.Once || c.Listen != consoleListen || c.Override == nil {
		t.Fatalf("%+v", c)
	}
	s := settings.Defaults()
	c.Override(&s)
	if time.Duration(s.Grace) != 3*time.Second || s.MaxDuration != settings.Defaults().MaxDuration || s.KeepHives || s.RegistryLog {
		t.Errorf("override changed %+v", s)
	}
	c, err = parseRunFlags([]string{"-folders-root", ` C:\Program Files ; D:\Apps;`, "-folders-limit", "30s"})
	if err != nil {
		t.Fatal(err)
	}
	s = settings.Defaults()
	s.Folders.Enabled = false
	c.Override(&s)
	if !s.Folders.Enabled || strings.Join(s.Folders.Roots, "|") != `C:\Program Files|D:\Apps` || time.Duration(s.Folders.Limit) != 30*time.Second {
		t.Errorf("-folders-root override: %+v", s.Folders)
	}
	c, _ = parseRunFlags([]string{"-folders=false"})
	s = settings.Defaults()
	c.Override(&s)
	if s.Folders.Enabled {
		t.Error("-folders=false did not turn the listing off")
	}
	c, err = parseRunFlags([]string{"-registry-log"})
	if err != nil {
		t.Fatal(err)
	}
	s = settings.Defaults()
	c.Override(&s)
	if !s.RegistryLog || s.Grace != settings.Defaults().Grace {
		t.Errorf("-registry-log override: %+v", s)
	}
	c, err = parseRunFlags([]string{"-folder-log"})
	if err != nil {
		t.Fatal(err)
	}
	s = settings.Defaults()
	c.Override(&s)
	if !s.Folders.Log || !s.Folders.Enabled || s.RegistryLog {
		t.Errorf("-folder-log override: %+v", s.Folders)
	}
	if c, _ := parseRunFlags(nil); c.Override != nil {
		t.Error("override without flags")
	}
	if _, err := parseRunFlags([]string{"extra"}); err == nil {
		t.Error("accepted an argument")
	}
	sc, err := parseServiceFlags([]string{"-listen", ""})
	if err != nil || sc.Listen != "" || sc.Mode != "service" {
		t.Errorf("service flags %+v %v", sc, err)
	}
}

func TestOpenLogRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "regwatch.log")
	os.WriteFile(path, bytes.Repeat([]byte("x"), maxLog+1), 0o644)
	f, err := openLog(path)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("new\n")
	f.Close()
	if b, _ := os.ReadFile(path); string(b) != "new\n" {
		t.Errorf("log = %d bytes", len(b))
	}
	if st, err := os.Stat(path + ".1"); err != nil || st.Size() != maxLog+1 {
		t.Errorf("old log: %v", err)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func netListen() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }
