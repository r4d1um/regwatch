// SPDX-License-Identifier: MIT

package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/r4d1um/regwatch/internal/hivediff"
)

// group is all changes of one key, for the HTML view.
type group struct {
	Key     string
	Kind    hivediff.Kind // key_added / key_deleted, or "" when only values changed
	Nested  bool
	Writers []Writer // of the key change itself
	Changes []Change
}

func groups(cs []Change) []group {
	var out []group
	for _, c := range cs {
		if c.Value == nil { // key change starts its own group
			out = append(out, group{Key: c.Key, Kind: c.Kind, Nested: c.Nested, Writers: c.Writers})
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
	"writer": func(w Writer) string {
		name := w.Image
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		if name == "" {
			name = "pid"
		}
		s := fmt.Sprintf("%s (%d)", name, w.PID)
		if w.Count > 1 {
			s += fmt.Sprintf(" \u00d7%d", w.Count)
		}
		return s
	},
	"flabel": func(k string) string {
		return map[string]string{FolderAdded: "folder added", FolderDeleted: "folder deleted"}[k]
	},
	"size":   humanSize,
	"num":    thousands,
	"secs":   secs,
	"denied": deniedList,
	"added": func(fs []FolderChange) (n int) {
		for _, f := range fs {
			if f.Kind == FolderAdded {
				n++
			}
		}
		return n
	},
	"join": strings.Join,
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
.folder_added{color:var(--add);background:var(--addbg)}.folder_deleted{color:var(--del);background:var(--delbg)}
table.fold td.r,table.fold th.r{text-align:right;white-space:nowrap}table.fold td.k{width:1%;white-space:nowrap}
.nested{margin-left:18px}details{margin-top:24px}summary{cursor:pointer;font-weight:600}
.proc td{font-size:13px}.stack code{word-break:break-all}code{font-family:ui-monospace,Consolas,monospace}
.warn{border-left:4px solid var(--chg);padding:8px 12px;background:var(--panel);margin:8px 0}
.ent{display:block}.ent.add{color:var(--add)}.ent.del{color:var(--del)}
details.full{margin-top:4px}details.full summary{font-family:system-ui,sans-serif;font-size:12px;font-weight:400;color:var(--muted)}
.by{display:block;margin-top:2px;font-family:system-ui,sans-serif;font-size:12px;color:var(--muted);word-break:normal;overflow-wrap:anywhere}
.key .by{display:inline-block;margin-left:8px}
.by b{font-weight:600;color:var(--fg)}.by i{font-style:normal;border-bottom:1px dotted var(--muted);cursor:help}
@media (max-width:600px){main{padding:16px 12px}.nested{margin-left:10px}
table.chg,table.chg tbody{display:block}table.chg tr.hd{display:none}
table.chg tr{display:grid;grid-template-columns:auto 1fr;column-gap:8px;padding:8px 12px;border-top:1px solid var(--line)}
table.chg td{display:block;border:0;padding:2px 0;min-width:0}
table.chg td.k{grid-column:1;grid-row:1}table.chg td.t{grid-column:2;grid-row:1;align-self:center;color:var(--muted);font-size:12px}
table.chg td.n,table.chg td.o,table.chg td.w{grid-column:1/-1}table.chg td.n{font-weight:600}table.chg td.n .by,table.chg td.n .muted{font-weight:400}
table.chg td.none{display:none}
table.chg td[data-l]::before{content:attr(data-l);display:block;font-family:system-ui,sans-serif;font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
table.chg td.o+td.w{margin-top:4px}
table.stack,table.stack tbody{display:block}table.stack tr.hd{display:none}
table.stack tr{display:block;padding:8px 12px;border-top:1px solid var(--line)}table.stack tr.hd+tr{border-top:0}
table.stack td{display:block;border:0;padding:2px 0;min-width:0}table.stack td.s{display:inline-block;margin-right:18px}
table.stack td.none{display:none}table.stack td.r{text-align:left}table.stats tr{display:grid;grid-template-columns:1fr 1fr;column-gap:12px}table.stats td.s{margin:0}
table.stack td[data-l]::before{content:attr(data-l);display:block;font-family:system-ui,sans-serif;font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}}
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
{{with .Environment}}<div class="card"><span>Environment variables</span><b>{{len .}}</b></div>{{end}}
{{with .Folders}}<div class="card"><span>Folders added</span><b>{{added .Changes}}</b></div>{{end}}
</div>
{{with .RegistryLog}}<h2>Registry event log</h2>
<div class="panel"><table class="stack stats"><tr class="hd"><th>Events</th><th>Of session processes</th><th>Writes</th><th>Matched to a change</th><th>Unknown key</th><th>Lost</th></tr>
<tr><td class="s" data-l="Events">{{.Events}}</td><td class="s" data-l="Of session processes">{{.WatchedEvents}}</td><td class="s" data-l="Writes">{{.Writes}}{{if .Dropped}} (+{{.Dropped}} not kept){{end}}</td><td class="s" data-l="Matched to a change">{{.Attributed}}</td><td class="s" data-l="Unknown key">{{.Unresolved}}</td><td class="s" data-l="Lost">{{.EventsLost}} events, {{.BuffersLost}} buffers</td></tr></table></div>
<p class="muted">Which process wrote a change comes from ETW registry events; the snapshots stay the source of truth. <i>~</i> marks a match by the end of the key path only (the handle was opened before the log started).</p>
{{with .Unmatched}}<details><summary>Writes without a listed change ({{len .}})</summary>
<div class="panel"><table class="proc stack"><tr class="hd"><th>Time</th><th>PID</th><th>Operation</th><th>Key</th><th>Value</th></tr>
{{range .}}<tr><td class="s" data-l="Time">{{ts .Time}}</td><td class="s" data-l="PID">{{.PID}}</td><td class="s" data-l="Operation">{{.Op}}</td><td data-l="Key"><code>{{if .Partial}}~ {{end}}{{if .Key}}{{.Key}}{{else}}(unknown){{end}}</code></td><td{{if not .Value}} class="none"{{end}} data-l="Value"><code>{{if .Value}}{{vname .Value}}{{end}}</code></td></tr>{{end}}
</table></div></details>{{end}}{{end}}
{{with .Session.Processes}}<h2>Processes</h2>
<div class="panel"><table class="proc stack"><tr class="hd"><th>PID</th><th>Parent</th><th>Image</th><th>Command line</th><th>Started</th><th>Joined</th></tr>
{{range .}}<tr><td class="s" data-l="PID">{{.PID}}</td><td class="s" data-l="Parent">{{.ParentPID}}</td><td data-l="Image"><code>{{.Image}}</code></td><td{{if not .CommandLine}} class="none"{{end}} data-l="Command line"><code>{{.CommandLine}}</code></td><td class="s" data-l="Started">{{ts .Started}}</td><td class="s" data-l="Joined">{{.Joined}}</td></tr>{{end}}
</table></div>{{end}}
{{with .Environment}}<h2>Environment variables</h2>
<p class="muted">Persistent variables the session set (they are also listed under Changes). Values are shown as stored, <code>%VAR%</code> not expanded. For lists like <code>Path</code> only the entries that came or went are shown; programs already running keep the old values until they restart.</p>
<div class="panel"><table class="chg env"><colgroup><col style="width:110px"><col style="width:24%"><col><col></colgroup>
<tr class="hd"><th></th><th>Variable</th><th>Old</th><th>New</th></tr>
{{range .}}<tr><td class="k"><span class="tag {{.Kind}}">{{label .Kind}}</span></td><td class="v n">{{.Name}} <span class="muted">{{.Scope}}{{if .New}}{{if eq .New.Type "REG_EXPAND_SZ"}}, expandable{{end}}{{end}}</span>{{template "writers" .Writers}}</td>
{{if and .List .Old .New}}<td class="v o{{if not .EntriesRemoved}} none{{end}}" data-l="Removed">{{range .EntriesRemoved}}<span class="ent del">&minus; {{.}}</span>{{end}}</td><td class="v w" data-l="Added">{{range .EntriesAdded}}<span class="ent add">+ {{.}}</span>{{end}}{{if .Reordered}}<span class="ent muted">entries reordered</span>{{end}}{{if not (or .EntriesAdded .EntriesRemoved .Reordered)}}<span class="ent muted">same entries, spelling changed</span>{{end}}<details class="full"><summary>full value</summary>{{.New.Text}}</details></td>
{{else}}<td class="v o{{if not .Old}} none{{end}}" data-l="Old">{{with .Old}}{{if .Text}}{{.Text}}{{else}}<span class="muted">(empty)</span>{{end}}{{end}}</td><td class="v w{{if not .New}} none{{end}}" data-l="New">{{with .New}}{{if .Text}}{{.Text}}{{else}}<span class="muted">(empty)</span>{{end}}{{end}}</td>{{end}}</tr>{{end}}
</table></div>{{end}}
<h2>Changes</h2>
{{template "groups" .Changes}}
{{if not .Changes}}<p class="muted">No changes outside the noise filter.</p>{{end}}
{{with .Noise}}<details><summary>Filtered as noise ({{len .}})</summary>{{template "groups" .}}</details>{{end}}
{{with .Folders}}<h2>Folders</h2>
<p class="muted">Listed {{num .Before.Dirs}} folders below <code>{{join .Roots ", "}}</code> before the session ({{secs .Before.Seconds}}) and {{num .After.Dirs}} after it ({{secs .After.Seconds}}). New folders are shown topmost only; <code>cleanup.ps1</code> moves them to the Recycle Bin (it only shows what it would do unless run with <code>-Apply</code>).</p>
{{if .Changes}}{{template "folders" .Changes}}{{else}}<p class="muted">No new or deleted folders outside the noise filter.</p>{{end}}
{{with .Noise}}<details><summary>Filtered as noise ({{len .}})</summary>{{template "folders" .}}</details>{{end}}
{{with .Log}}<h2>Folder event log</h2>
<div class="panel"><table class="stack stats"><tr class="hd"><th>Events</th><th>New folders, all processes</th><th>Of session processes</th><th>Listed new folders</th><th>Inside them</th><th>Lost</th></tr>
<tr><td class="s" data-l="Events">{{.Events}}</td><td class="s" data-l="New folders, all processes">{{.Created}}</td><td class="s" data-l="Of session processes">{{.Watched}}{{if .Dropped}} (+{{.Dropped}} not kept){{end}}</td><td class="s" data-l="Listed new folders">{{.Attributed}}</td><td class="s" data-l="Inside them">{{.Inside}}</td><td class="s" data-l="Lost">{{.EventsLost}} events, {{.BuffersLost}} buffers</td></tr></table></div>
<p class="muted">Which process created a folder comes from ETW file events; the listings stay the source of truth. <i>~</i> marks a process that only created folders inside it.</p>
{{with .Unmatched}}<details><summary>New folders without a listed change ({{len .}})</summary>
<div class="panel"><table class="proc stack"><tr class="hd"><th>Time</th><th>PID</th><th>Folder</th></tr>
{{range .}}<tr><td class="s" data-l="Time">{{ts .Time}}</td><td class="s" data-l="PID">{{.PID}}</td><td data-l="Folder"><code>{{.Path}}</code></td></tr>{{end}}
</table></div></details>{{end}}{{end}}
{{if or .Before.Denied .After.Denied}}<details><summary>Folders that could not be read ({{.Before.Denied}} before, {{.After.Denied}} after; not compared)</summary>
<div class="panel"><table class="stack"><tr class="hd"><th>Folder</th><th>Listing</th></tr>{{range denied .Before.DeniedSample .After.DeniedSample}}<tr><td><code>{{.Path}}</code></td><td class="s muted">{{.When}}</td></tr>{{end}}</table></div></details>{{end}}
{{end}}
<h2>Compared hives</h2>
<div class="panel"><table class="stack"><tr class="hd"><th>Mount</th><th>Before</th><th>After</th></tr>
{{range .Hives}}<tr><td data-l="Mount"><code>{{.Mount}}</code></td><td data-l="Before"><code>{{.Before}}</code></td><td data-l="After"><code>{{.After}}</code></td></tr>{{end}}
</table></div>
</main></body></html>
{{define "groups"}}{{range groups .}}<div class="panel{{if .Nested}} nested{{end}}">
<div class="key">{{if .Kind}}<span class="tag {{.Kind}}">{{label .Kind}}</span>{{end}}{{.Key}}{{template "writers" .Writers}}</div>
{{if .Changes}}<table class="chg"><colgroup><col style="width:110px"><col style="width:24%"><col style="width:13%"><col><col></colgroup>
<tr class="hd"><th></th><th>Value</th><th>Type</th><th>Old</th><th>New</th></tr>
{{range .Changes}}<tr><td class="k"><span class="tag {{.Kind}}">{{label .Kind}}</span></td><td class="v n">{{vname .Value}}{{if .Noise}}<br><span class="muted">rule: {{.Noise}}</span>{{end}}{{template "writers" .Writers}}</td>
<td class="t">{{if .New}}{{.New.Type}}{{else if .Old}}{{.Old.Type}}{{end}}</td>
<td class="v o{{if not .Old}} none{{end}}" data-l="Old">{{with .Old}}{{template "data" .}}{{end}}</td><td class="v w{{if not .New}} none{{end}}" data-l="New">{{with .New}}{{template "data" .}}{{end}}</td></tr>{{end}}
</table>{{end}}</div>{{end}}{{end}}
{{define "folders"}}<div class="panel"><table class="stack fold"><tr class="hd"><th></th><th>Folder</th><th class="r">Files</th><th class="r">Subfolders</th><th class="r">Size</th></tr>
{{range .}}<tr><td class="s k"><span class="tag {{.Kind}}">{{flabel .Kind}}</span></td><td><code>{{.Path}}</code>{{template "creators" .Creators}}{{if .Noise}}<br><span class="muted">rule: {{.Noise}}</span>{{end}}</td>{{if eq .Kind "folder_added"}}<td class="s r" data-l="Files">{{num .Files}}</td><td class="s r" data-l="Subfolders">{{num .Dirs}}</td><td class="s r" data-l="Size">{{size .Bytes}}</td>{{else}}<td class="s r none">-</td><td class="s r" data-l="Subfolders">{{num .Dirs}}</td><td class="s r none">-</td>{{end}}</tr>{{end}}
</table></div>{{end}}
{{define "data"}}{{if .Display}}{{.Display}}{{else}}<span class="muted">(empty)</span>{{end}}{{end}}
{{define "creators"}}{{with .}}<span class="by">by {{range $i, $w := .}}{{if $i}}, {{end}}{{if $w.Partial}}<i title="created folders inside it only">~</i>{{end}}<b title="{{$w.Image}}">{{writer $w}}</b>{{end}}</span>{{end}}{{end}}
{{define "writers"}}{{with .}}<span class="by">by {{range $i, $w := .}}{{if $i}}, {{end}}{{if $w.Partial}}<i title="matched by the end of the key path only">~</i>{{end}}<b title="{{$w.Image}}">{{writer $w}}</b>{{end}}</span>{{end}}{{end}}`))

// WriteHTML writes the self-contained HTML report (no external resources).
func (r *Report) WriteHTML(w io.Writer) error {
	return page.Execute(w, r)
}

// humanSize formats bytes like Explorer does (1024-based, one decimal).
func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// thousands writes 312455 as "312,455".
func thousands(n int) string {
	s := fmt.Sprint(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// secs formats a listing time: milliseconds below a second.
func secs(s float64) string {
	d := time.Duration(s * float64(time.Second))
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

type deniedFolder struct{ Path, When string }

// deniedList merges the unreadable folders of both listings, in order.
func deniedList(before, after []string) []deniedFolder {
	var out []deniedFolder
	idx := map[string]int{}
	for _, p := range before {
		idx[strings.ToUpper(p)] = len(out)
		out = append(out, deniedFolder{p, "before"})
	}
	for _, p := range after {
		if i, ok := idx[strings.ToUpper(p)]; ok {
			out[i].When = "before and after"
			continue
		}
		out = append(out, deniedFolder{p, "after"})
	}
	return out
}
