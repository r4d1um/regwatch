# Design notes

Short records of the bigger decisions: what and why.

## Layout

| Package | Role | Platform |
|---|---|---|
| `internal/hive` | read-only regf parser | any |
| `internal/hive/hivetest` | builds sample hives for tests, sample install scenario | any |
| `internal/hivediff` | compares two hives | any |
| `internal/noise` | noise rules, splits kept/filtered changes | any |
| `internal/glob` | path patterns for noise and detection rules | any |
| `internal/report` | JSON, HTML, undo `.reg` | any |
| `internal/detect` | detection rules and session tracker (pure logic) | any |
| `internal/session` | wires tracker, suspend, snapshots, diff, report | any (side effects injected) |
| `internal/snapshot` | `reg save` of the target hives | Windows (logic testable anywhere) |
| `internal/proc` | suspend/resume a process | Windows |
| `internal/etw` | process start/stop events | Windows |
| `internal/settings` | UI-editable settings, validation, `settings.json` | any |
| `internal/reports` | report list, retention | any |
| `internal/watch` | main loop: events, ticks, settings reload, pruning, status | any (source injected) |
| `internal/web` | web UI, `/healthz`, `/version`, `/metrics`, JSON API | any |
| `internal/logring` | last log lines for the UI | any |
| `cmd/regwatch` | CLI, console watcher, service | any / Windows |

Logic packages get data passed in; I/O lives at the edges, so almost
everything is tested on Linux with sample data.

## Decisions

- **Snapshots plus offline diff instead of live registry hooks.** `reg save`
  gives a consistent copy of a hive; comparing two copies finds every change,
  including ones made by services (MSI) or other processes the installer talks
  to over COM. Live per-key notifications (`RegNotifyChangeKeyValue`) don't
  scale to whole hives and don't say what changed.
- **No kernel driver.** A registry filter driver (`CmRegisterCallbackEx`) would
  attribute every write to a process, but needs signing and can crash the
  system. ETW and `reg save` run in user mode.
- **Suspend the installer before the first snapshot.** Otherwise the installer
  could write before the snapshot is complete. ETW delivers start events with
  a small delay, so a few early writes can still be missed; the report says
  when suspending failed. Saving hives runs three at a time to keep the
  suspension short.
- **MSI.** `msiexec /i` hands the work to the Windows Installer service
  (`msiexec /V`), which is not a child of the installer. A `join` rule adds the
  service process to a running session (never starts one), so the session
  stays open until it is done. The snapshots capture its writes either way.
- **Ending a session.** Default: when every process of the tree has exited,
  plus 15 s grace for late writes. `roots` mode ends when only the matched
  processes have exited (for installers that start a tray app at the end).
  `ignore` rules (browsers, Windows servicing) neither start nor join a session.
  A session that never ends is cut at the maximum duration (1 h).
- **Open question "only installers or any program?"** – decided: rules are
  generic (image pattern, optional command-line regexp and parent), installers
  are only the default set. Users add their own in the UI.
- **Open question "undo from the start?"** – decided: `undo.reg` is generated
  for every report from the start (it is derived from the diff, cheap and
  testable), but RegWatch never applies it by itself.
- **Noise is listed, not dropped.** A rule that is too broad stays visible.
  Changes nested in an added/deleted key follow their topmost key, so the
  report never shows half a key.
- **Own hive parser, stdlib only.** No third-party modules; the parser is
  fuzz-style tested against corrupt input (cycles in subkey lists, shared
  value lists, oversized counts) and cross-checked in CI with regipy.
- **Report files** are written under a temporary name and renamed;
  `report.json` is written last and marks a complete report.
- **Settings in the UI.** Detection rules, noise rules, grace period, end mode
  and retention will be editable in the service's local web UI; the defaults
  in code are only the initial values.

- **ETW consumer without wrappers.** A private real-time session
  (`StartTrace`/`EnableTraceEx2`/`OpenTrace`/`ProcessTrace`) for
  `Microsoft-Windows-Kernel-Process`, keyword `WINEVENT_KEYWORD_PROCESS`,
  called through `syscall` (stdlib only). Event fields are read by name with
  `TdhGetProperty`, so new event versions (which insert fields) don't break
  the decoder. The flush timer is 100 ms (1 s on systems without millisecond
  flush timers) to keep the delay before the suspend short. Image paths come
  from `QueryFullProcessImageNameW` (DOS form); if the process is already gone,
  the kernel path from the event is mapped with `QueryDosDevice`. The command
  line is read with `NtQueryInformationProcess(ProcessCommandLineInformation)`
  right after the start event; it is empty for processes that exited before.
  A stale session of the same name (left by a crash) is stopped and replaced.
  The structure layouts are checked against the SDK sizes in a Windows test.
- **End-to-end test on the CI runner.** `tools/fakesetup` (built as
  `contoso-widget-setup.exe`) writes known keys directly and through a child
  `reg.exe`; the test runs `regwatch run -once` against it, checks the report
  and imports the undo file for the test keys to prove it reverts them.

- **Service without x/sys.** `regwatch service` speaks the Service Control
  Manager protocol directly (`StartServiceCtrlDispatcherW`,
  `RegisterServiceCtrlHandlerExW`, `SetServiceStatus` through `syscall`),
  so the module stays stdlib-only. It reports RUNNING only once ETW delivers
  events; a stop finishes a running session (second snapshot, report) and
  sends checkpoints meanwhile. If the event source fails the service stops
  with an error and the SCM restarts it (`sc failureflag 1`).
- **One loop for console and service.** `internal/watch` gets the event
  channel passed in; `serve` wires ETW, the loop and the web UI. The whole
  path runs on Linux in tests with a scripted source and the sample saver.
  Console and service use different ETW session names and ports, so
  `regwatch run` works next to the service.
- **Settings apply between sessions.** The tracker holds the running session,
  so a saved change waits until it has ended ("pending" in the UI). Flags of
  `regwatch run` override settings in memory and are never saved. A broken
  `settings.json` does not stop the service: it runs on the defaults, logs a
  warning and the next save replaces the file. Saves carry the revision they
  were based on; a stale one is refused (two browser tabs).
- **Web UI security.** No login, so it only listens on loopback, answers only
  Host `localhost`/loopback IPs (DNS rebinding), refuses writes with a
  foreign `Origin` or without a JSON content type (CSRF), sends a strict CSP
  (no inline script; report pages get inline styles and no scripts) and loads
  nothing from other servers. Report files are served by ID with a fixed file
  name list, never by path.
- **Retention** deletes `report.json` first, then the folder, so a
  half-deleted report is never listed. Incomplete folders are left alone.

## Next steps

1. Optional per-PID registry event log (ETW `Microsoft-Windows-Kernel-Registry`)
   to attribute changes to processes.
2. Releases: version in one place, tag + release from CI when it changes.
