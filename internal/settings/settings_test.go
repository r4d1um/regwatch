// SPDX-License-Identifier: MIT

package settings

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r4d1um/regwatch/internal/detect"
)

func TestDefaultsCompile(t *testing.T) {
	c, err := Defaults().Compile()
	if err != nil {
		t.Fatal(err)
	}
	if c.Config != detect.DefaultConfig() {
		t.Errorf("config %+v, want the tracker defaults %+v", c.Config, detect.DefaultConfig())
	}
}

func TestFoldersCompile(t *testing.T) {
	s := Defaults()
	env := map[string]string{"SystemDrive": "C:", "SystemRoot": `C:\Windows`, "ProgramData": `C:\ProgramData`,
		"ProgramFiles": `C:\Program Files`, "ProgramFiles(x86)": `C:\Program Files (x86)`}
	fs, err := s.compileFolders(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(fs.Config.Roots, "|"), `C:\*|C:\Program Files|C:\Program Files (x86)|C:\ProgramData|C:\Users`; got != want {
		t.Errorf("roots %q, want %q", got, want)
	}
	if fs.Config.Exclude[0] != `C:\Windows` || fs.Limit != 2*time.Minute || fs.WarmUp != 3*time.Hour {
		t.Errorf("setup %+v", fs)
	}
	if r, ok := fs.Filter.Match(`C:\Config.Msi`); !ok || r != "msi-rollback" {
		t.Errorf("filter: %q %v", r, ok)
	}

	// A final \* (also with / or a trailing backslash) is allowed; warm-up 0 is off.
	s.Folders.Roots, s.Folders.WarmUp = []string{`D:\*`, `E:/Tools/*/`, `F:\Data\*\`}, 0
	if fs, err := s.compileFolders(os.Getenv); err != nil || strings.Join(fs.Config.Roots, "|") != `D:\*|E:\Tools\*|F:\Data\*` {
		t.Errorf("shallow roots: %v %v", fs, err)
	}

	// Off: no setup, but the rules are still checked.
	s.Folders.Enabled, s.Folders.Roots = false, nil
	if fs, err := s.compileFolders(os.Getenv); err != nil || fs != nil {
		t.Errorf("disabled: %v %v", fs, err)
	}
}

func TestDurationJSON(t *testing.T) {
	b, _ := json.Marshal(Duration(90 * time.Second))
	if string(b) != `"1m30s"` {
		t.Errorf("marshal = %s", b)
	}
	for in, want := range map[time.Duration]string{time.Hour: "1h", 150 * time.Minute: "2h30m", 2 * time.Minute: "2m",
		0: "0s", 15 * time.Second: "15s", time.Hour + time.Second: "1h0m1s", 1500 * time.Millisecond: "1.5s"} {
		if got := Duration(in).String(); got != want {
			t.Errorf("%v -> %q, want %q", in, got, want)
		}
	}
	var d Duration
	for in, want := range map[string]time.Duration{`"15s"`: 15 * time.Second, `" 2m "`: 2 * time.Minute, `5000000000`: 5 * time.Second} {
		if err := json.Unmarshal([]byte(in), &d); err != nil || time.Duration(d) != want {
			t.Errorf("%s -> %v, %v; want %v", in, time.Duration(d), err, want)
		}
	}
	if err := json.Unmarshal([]byte(`"soon"`), &d); err == nil {
		t.Error("accepted a bad duration")
	}
}

func TestCompileRejects(t *testing.T) {
	cases := map[string]func(*Settings){
		"grace":                       func(s *Settings) { s.Grace = Duration(11 * time.Minute) },
		"max_duration":                func(s *Settings) { s.MaxDuration = Duration(time.Second) },
		"end_when":                    func(s *Settings) { s.EndWhen = "never" },
		"retention_days":              func(s *Settings) { s.RetentionDays = -1 },
		"detection_rules[":            func(s *Settings) { s.Detection[0].Name = "" },
		"twice":                       func(s *Settings) { s.Detection[1].Name = strings.ToUpper(s.Detection[0].Name) },
		"action":                      func(s *Settings) { s.Detection[0].Action = "watch" },
		"image pattern":               func(s *Settings) { s.Detection[0].Image = " " },
		"detection_rules:":            func(s *Settings) { s.Detection[0].CommandLine = "(" },
		"noise_rules[":                func(s *Settings) { s.Noise[0].Name = "" },
		"noise_rules:":                func(s *Settings) { s.Noise[0].Key = "" },
		"folders.limit":               func(s *Settings) { s.Folders.Limit = Duration(time.Second) },
		"folders.roots: at least":     func(s *Settings) { s.Folders.Roots = nil },
		"folders.roots: line 2":       func(s *Settings) { s.Folders.Roots = []string{`C:\`, " "} },
		"patterns only":               func(s *Settings) { s.Folders.Roots = []string{`C:\Users\*\AppData`} },
		"only a final":                func(s *Settings) { s.Folders.Roots = []string{`C:\Prog*`} },
		"folders.warm_up":             func(s *Settings) { s.Folders.WarmUp = Duration(time.Minute) },
		"folders.exclude":             func(s *Settings) { s.Folders.Exclude = append(s.Folders.Exclude, "") },
		"folder_noise_rules[0]: name": func(s *Settings) { s.FolderNoise[0].Name = "" },
		"folder_noise_rules[1]: path": func(s *Settings) { s.FolderNoise[1].Path = " " },
	}
	for want, mutate := range cases {
		s := Defaults()
		mutate(&s)
		_, err := s.Compile()
		var fe *FieldError
		if err == nil || !errors.As(err, &fe) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "settings.json")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s, rev := st.Get()
	s.Grace = Duration(3 * time.Second)
	s.EndWhen = detect.EndRoots
	s.Detection = append(s.Detection, detect.Rule{Name: "contoso-agent", Enabled: true, Action: detect.Track, Image: "contoso-agent.exe"})
	rev2, err := st.Put(s, rev)
	if err != nil || rev2 != rev+1 {
		t.Fatalf("put: rev %d, %v", rev2, err)
	}
	select {
	case <-st.Changed():
	default:
		t.Error("no change signal")
	}
	if _, err := st.Put(s, rev); !errors.Is(err, ErrConflict) {
		t.Errorf("stale revision: %v, want ErrConflict", err)
	}

	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := again.Get()
	if got.Grace != s.Grace || got.EndWhen != detect.EndRoots || got.Detection[len(got.Detection)-1].Name != "contoso-agent" {
		t.Errorf("reloaded %+v", got)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `"grace": "3s"`) {
		t.Errorf("file is not readable text:\n%s", raw)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestStoreRejectsInvalidPut(t *testing.T) {
	st := NewMemory(Defaults())
	s, rev := st.Get()
	s.EndWhen = "later"
	if _, err := st.Put(s, rev); err == nil {
		t.Fatal("accepted invalid settings")
	}
	if cur, r := st.Get(); cur.EndWhen != detect.EndTree || r != rev {
		t.Error("invalid put changed the store")
	}
}

func TestGetReturnsCopy(t *testing.T) {
	st := NewMemory(Defaults())
	s, _ := st.Get()
	s.Detection[0].Name = "changed"
	if cur, _ := st.Get(); cur.Detection[0].Name == "changed" {
		t.Error("Get shares the rule slice")
	}
}

func TestOpenInvalidFileKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage":  "{not json",
		"unknown":  `{"grace":"5s","colour":"red"}`,
		"invalid":  `{"end_when":"never"}`,
		"newer":    `{"schema":99}`,
		"badregex": `{"detection_rules":[{"name":"x","enabled":true,"action":"track","image":"a.exe","command_line":"("}]}`,
	} {
		path := filepath.Join(dir, name+".json")
		os.WriteFile(path, []byte(content), 0o644)
		st, err := Open(path)
		if !errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s: err = %v, want ErrInvalidFile", name, err)
		}
		if s, _ := st.Get(); s.EndWhen != detect.EndTree || len(s.Detection) != len(detect.DefaultRules()) {
			t.Errorf("%s: store does not hold the defaults", name)
		}
		if b, _ := os.ReadFile(path); string(b) != content {
			t.Errorf("%s: file was changed", name)
		}
	}
}

func TestPartialFileKeepsOtherDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(path, []byte(`{"schema":1,"grace":"30s"}`), 0o644)
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := st.Get()
	if time.Duration(s.Grace) != 30*time.Second || s.RetentionDays != 90 || len(s.Noise) == 0 ||
		!s.Folders.Enabled || len(s.Folders.Roots) == 0 || len(s.FolderNoise) == 0 {
		t.Errorf("got %+v", s)
	}
}
