// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	e2eService = "RegWatchE2E"
	e2eListen  = "127.0.0.1:18765"
)

// TestEndToEndService installs regwatch as a real Windows service, checks
// its web endpoints, changes a setting through the API, runs the fake
// installer, checks the report and stops the service through the SCM.
//
// Like TestEndToEnd it needs administrator rights and REGWATCH_E2E=1.
func TestEndToEndService(t *testing.T) {
	if os.Getenv("REGWATCH_E2E") != "1" {
		t.Skip("set REGWATCH_E2E=1 (needs administrator rights, installs a service, writes test keys)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	dir := t.TempDir()
	regwatch := filepath.Join(dir, "regwatch.exe")
	setup := filepath.Join(dir, "contoso-widget-setup.exe")
	build(t, regwatch, ".")
	build(t, setup, "../../tools/fakesetup")
	prepareKeys(t)
	data := filepath.Join(dir, "data")

	// Started outside the SCM, "service" explains itself and exits with 2.
	out, err := exec.Command(regwatch, "service", "-data", data).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 2 || !strings.Contains(string(out), "Service Control Manager") {
		t.Errorf("interactive service: %v: %s", err, out)
	}

	// 1. Register and start the service.
	_ = exec.Command("sc.exe", "delete", e2eService).Run()
	bin := `"` + regwatch + `" service -data "` + data + `" -listen ` + e2eListen
	sc(t, "create", e2eService, "binPath=", bin, "start=", "demand", "DisplayName=", "RegWatch E2E")
	t.Cleanup(func() {
		_ = exec.Command("sc.exe", "stop", e2eService).Run()
		waitState(t, "STOPPED", 60*time.Second)
		_ = exec.Command("sc.exe", "delete", e2eService).Run()
		if b, err := os.ReadFile(filepath.Join(data, "regwatch.log")); err == nil {
			t.Logf("regwatch.log:\n%s", b)
		}
	})
	sc(t, "start", e2eService)
	if !waitState(t, "RUNNING", 60*time.Second) {
		t.Fatal("service did not reach RUNNING")
	}
	var hz map[string]any
	if !poll(ctx, 60*time.Second, func() bool { return getJSON(t, "/healthz", &hz) == 200 && hz["status"] == "ok" }) {
		t.Fatalf("healthz never ok: %v", hz)
	}
	var v map[string]string
	if getJSON(t, "/version", &v); v["version"] != version {
		t.Errorf("version %v, want %q", v, version)
	}

	// 2. Shorten the grace period and list folders only below the test
	// folder, through the settings API.
	froot := prepareFolders(t, dir)
	var doc map[string]any
	getJSON(t, "/api/settings", &doc)
	doc["settings"].(map[string]any)["grace"] = "3s"
	doc["settings"].(map[string]any)["folders"].(map[string]any)["roots"] = []string{froot}
	doc["settings"].(map[string]any)["folders"].(map[string]any)["log"] = true
	if code, body := putJSON(t, "/api/settings", doc); code != 200 {
		t.Fatalf("put settings: %d %s", code, body)
	}
	if b, err := os.ReadFile(filepath.Join(data, "settings.json")); err != nil || !strings.Contains(string(b), `"grace": "3s"`) {
		t.Errorf("settings.json: %v\n%s", err, b)
	}
	var st map[string]any
	if !poll(ctx, 10*time.Second, func() bool {
		getJSON(t, "/api/status", &st)
		n, _ := st["settings_applied"].(float64)
		return n >= 2
	}) {
		t.Fatalf("settings not applied: %v", st)
	}

	// 3. Install, wait for the report.
	fs := exec.CommandContext(ctx, setup)
	fs.Env = append(os.Environ(), "REGWATCH_E2E_FOLDERS="+froot)
	out, err = fs.CombinedOutput()
	t.Logf("fakesetup: %s", strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("fakesetup: %v", err)
	}
	var list struct {
		Reports []struct {
			ID string `json:"id"`
		} `json:"reports"`
	}
	if !poll(ctx, 3*time.Minute, func() bool { getJSON(t, "/api/reports", &list); return len(list.Reports) > 0 }) {
		t.Fatal("no report within 3 minutes")
	}
	if len(list.Reports) != 1 {
		t.Fatalf("want 1 report, got %+v", list.Reports)
	}
	id := list.Reports[0].ID
	r := checkInstallReport(t, filepath.Join(data, "reports", id, "report.json"), dir)
	checkCreators(t, r, froot)
	checkFolders(t, r, filepath.Join(data, "reports", id, "report.json"), froot)
	if code := getJSON(t, "/reports/"+id+"/report.html", nil); code != 200 {
		t.Errorf("report.html over HTTP: %d", code)
	}

	res, err := http.Get("http://" + e2eListen + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, want := range []string{"regwatch_up 1", "regwatch_source_running 1", "regwatch_reports_total 1", "regwatch_sessions_total 1"} {
		if !strings.Contains(string(m), want+"\n") {
			t.Errorf("metrics lack %q", want)
		}
	}

	// 4. Stop through the SCM; the web UI goes away with it.
	sc(t, "stop", e2eService)
	if !waitState(t, "STOPPED", 60*time.Second) {
		t.Fatal("service did not stop")
	}
	if _, err := http.Get("http://" + e2eListen + "/healthz"); err == nil {
		t.Error("web UI still answers after the service stopped")
	}
	log, _ := os.ReadFile(filepath.Join(data, "regwatch.log"))
	for _, want := range []string{"(service) starting", "watching process starts", "settings saved from the web UI", "report written", "stopped"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("regwatch.log lacks %q", want)
		}
	}
}

func sc(t *testing.T, args ...string) {
	t.Helper()
	if b, err := exec.Command("sc.exe", args...).CombinedOutput(); err != nil {
		t.Fatalf("sc %s: %v: %s", strings.Join(args, " "), err, b)
	}
}

// waitState waits until "sc query" shows the state (RUNNING, STOPPED).
func waitState(t *testing.T, state string, timeout time.Duration) bool {
	t.Helper()
	return poll(context.Background(), timeout, func() bool {
		b, _ := exec.Command("sc.exe", "query", e2eService).CombinedOutput()
		return strings.Contains(string(b), state) || strings.Contains(string(b), "1060") // 1060: no such service
	})
}

func poll(ctx context.Context, timeout time.Duration, ok func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if ok() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func getJSON(t *testing.T, path string, v any) int {
	t.Helper()
	c := http.Client{Timeout: 5 * time.Second}
	res, err := c.Get("http://" + e2eListen + path)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if v != nil && res.StatusCode == 200 {
		_ = json.Unmarshal(b, v)
	}
	return res.StatusCode
}

func putJSON(t *testing.T, path string, v any) (int, string) {
	t.Helper()
	body, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPut, "http://"+e2eListen+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}
