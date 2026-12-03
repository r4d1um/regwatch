// SPDX-License-Identifier: MIT

package report

import (
	"html/template"
	"io"
	"time"

	"github.com/r4d1um/regwatch/internal/hivediff"
)

// group is all changes of one key, for the HTML view.
type group struct {
	Key     string
	Kind    hivediff.Kind // key_added / key_deleted, or "" when only values changed
	Nested  bool
	Changes []Change
}

func groups(cs []Change) []group {
	var out []group
	for _, c := range cs {
		if c.Value == nil { // key change starts its own group
			out = append(out, group{Key: c.Key, Kind: c.Kind, Nested: c.Nested})
			continue
		}
		if len(out) == 0 || out[len(out)-1].Key != c.Key {
			out = append(out, group{Key: c.Key, Nested: c.Nested})
		}
		out[len(out)-1].Changes = append(out[len(out)-1].Changes, c)
	}
	return out
}

var funcs = template.FuncMap{
	"groups": groups,
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("2006-01-02 15:04:05Z")
	},
	"vname": func(p *string) string {
		if p == nil || *p == "" {
			return "(Default)"
		}
		return *p
	},
	"label": func(k hivediff.Kind) string {
		return map[hivediff.Kind]string{
			hivediff.KeyAdded: "key added", hivediff.KeyDeleted: "key deleted",
			hivediff.ValueAdded: "added", hivediff.ValueDeleted: "deleted", hivediff.ValueChanged: "changed",
		}[k]
	},
	"dur": func(a, b time.Time) string {
		if a.IsZero() || b.IsZero() {
			return "-"
		}
		return b.Sub(a).Round(time.Second).String()
	},
}

var page = template.Must(template.New("report").Funcs(funcs).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>regwatch report {{.Session.ID}}</title>
<style>
:root{color-scheme:light dark;--bg:#f6f7f9;--panel:#fff;--fg:#1d2330;--muted:#5d6676;--line:#dde1e8;
--add:#1a7f37;--del:#cf222e;--chg:#9a6700;--addbg:#dafbe1;--delbg:#ffebe9;--chgbg:#fff8c5}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--panel:#171b23;--fg:#e2e6ee;--muted:#9aa4b5;--line:#2a303c;
--add:#3fb950;--del:#f85149;--chg:#d29922;--addbg:#12261a;--delbg:#2d1416;--chgbg:#2b2410}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:24px}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:10px;overflow-x:auto}
.key{padding:8px 12px;font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all;border-bottom:1px solid var(--line)}
.key .tag{font-family:system-ui,sans-serif}
table{width:100%;border-collapse:collapse}table.chg{table-layout:fixed}td,th{padding:6px 12px;text-align:left;vertical-align:top;border-top:1px solid var(--line)}
th{font-size:12px;color:var(--muted);font-weight:600}
td.v{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;word-break:break-all}
.tag{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600;margin-right:6px}
.key_added,.value_added{color:var(--add);background:var(--addbg)}.key_deleted,.value_deleted{color:var(--del);background:var(--delbg)}
.value_changed{color:var(--chg);background:var(--chgbg)}
.nested{margin-left:18px}details{margin-top:24px}summary{cursor:pointer;font-weight:600}
.proc td{font-size:13px}.proc code{word-break:break-all}@media (max-width:600px){.proc td:nth-child(4),.proc th:nth-child(4){display:none}}code{font-family:ui-monospace,Consolas,monospace}
.warn{border-left:4px solid var(--chg);padding:8px 12px;background:var(--panel);margin:8px 0}
</style>
</head>
<body><main>
<h1>Registry changes &middot; {{if .Session.Rule}}{{.Session.Rule}}{{else}}manual diff{{end}}</h1>
<div class="muted">Session {{.Session.ID}} &middot; {{ts .Session.Started}} &rarr; {{ts .Session.Ended}} ({{dur .Session.Started .Session.Ended}}) &middot; regwatch {{.Version}}</div>
{{range .Warnings}}<div class="warn">{{.}}</div>{{end}}
<div class="cards">
<div class="card"><span>Keys added</span><b>{{.Summary.KeysAdded}}</b></div>
<div class="card"><span>Keys deleted</span><b>{{.Summary.KeysDeleted}}</b></div>
<div class="card"><span>Values added</span><b>{{.Summary.ValuesAdded}}</b></div>
<div class="card"><span>Values changed</span><b>{{.Summary.ValuesChanged}}</b></div>
<div class="card"><span>Values deleted</span><b>{{.Summary.ValuesDeleted}}</b></div>
<div class="card"><span>Filtered as noise</span><b>{{.Filtered}}</b></div>
</div>
{{with .Session.Processes}}<h2>Processes</h2>
<div class="panel"><table class="proc"><tr><th>PID</th><th>Parent</th><th>Image</th><th>Command line</th><th>Started</th><th>Joined</th></tr>
{{range .}}<tr><td>{{.PID}}</td><td>{{.ParentPID}}</td><td><code>{{.Image}}</code></td><td><code>{{.CommandLine}}</code></td><td>{{ts .Started}}</td><td>{{.Joined}}</td></tr>{{end}}
</table></div>{{end}}
<h2>Changes</h2>
{{template "groups" .Changes}}
{{if not .Changes}}<p class="muted">No changes outside the noise filter.</p>{{end}}
{{with .Noise}}<details><summary>Filtered as noise ({{len .}})</summary>{{template "groups" .}}</details>{{end}}
<h2>Compared hives</h2>
<div class="panel"><table><tr><th>Mount</th><th>Before</th><th>After</th></tr>
{{range .Hives}}<tr><td><code>{{.Mount}}</code></td><td><code>{{.Before}}</code></td><td><code>{{.After}}</code></td></tr>{{end}}
</table></div>
</main></body></html>
{{define "groups"}}{{range groups .}}<div class="panel{{if .Nested}} nested{{end}}">
<div class="key">{{if .Kind}}<span class="tag {{.Kind}}">{{label .Kind}}</span>{{end}}{{.Key}}</div>
{{if .Changes}}<table class="chg"><colgroup><col style="width:110px"><col style="width:24%"><col style="width:13%"><col><col></colgroup>
<tr><th></th><th>Value</th><th>Type</th><th>Old</th><th>New</th></tr>
{{range .Changes}}<tr><td><span class="tag {{.Kind}}">{{label .Kind}}</span></td><td class="v">{{vname .Value}}{{if .Noise}}<br><span class="muted">rule: {{.Noise}}</span>{{end}}</td>
<td>{{if .New}}{{.New.Type}}{{else if .Old}}{{.Old.Type}}{{end}}</td>
<td class="v">{{if .Old}}{{.Old.Display}}{{end}}</td><td class="v">{{if .New}}{{.New.Display}}{{end}}</td></tr>{{end}}
</table>{{end}}</div>{{end}}{{end}}`))

// WriteHTML writes the self-contained HTML report (no external resources).
func (r *Report) WriteHTML(w io.Writer) error {
	return page.Execute(w, r)
}
