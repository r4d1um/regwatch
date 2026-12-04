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
| `internal/etw` | process start/stop, registry and folder-create events | Windows (decoding any) |
| `internal/reglog` | registry write log: key paths, attribution | any |
| `internal/filelog` | folder creation log and attribution (`filelogtest`: scripted source, sample install) | any |
| `internal/pidwin` | PID windows and replay ring shared by both logs | any |
| `internal/folders` | folder listings before/after, compare, folder noise rules | any (lister injected) |
| `internal/folders/folderstest` | in-memory file system, sample install scenario | any |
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

- **Registry event log: attribution, not detection.** The snapshots decide
  what changed; `Microsoft-Windows-Kernel-Registry` only says who wrote it.
  ETW can lose events under load and the report says so, so a change
  without a writer is still a change. The provider has no per-process
  filter that follows a growing process tree, so it runs in its own
  real-time session only while a session runs (keywords CreateKey, OpenKey,
  DeleteKey, SetValueKey, DeleteValueKey = `0x7300`, no reads), and events
  are filtered in user mode. An idle CI runner produces about 2,000 events/s.
- **Key paths from key objects.** Set, delete-value and delete-key events
  carry only `KeyObject`; create and open events name a key relative to
  `BaseObject`. The collector keeps object -> path for the watched
  processes (two generations of 100k entries, no close events needed: a
  reused address is overwritten by the next open). Handles opened before
  the log started (e.g. a test process's `HKCU` handle) give only the
  trailing part of the path; such writes match changes whose key ends with
  it and are marked partial. On the CI runner the fake installer's
  `HKLM` writes were all partial (its `HKLM` handle is opened while the
  process starts) and its `HKU` writes were full paths; all 12 test
  writes were still attributed. `\REGISTRY\USER\<sid>\Software\Classes` is
  mapped to the `<sid>_Classes` hive the snapshot sees.
- **Late joins.** A child's registry events can arrive before its start
  event reaches the tracker (two ETW sessions). Events of processes that
  are not watched yet stay in a ring (64k) and are replayed when the
  process joins; when a process exits, writes after its exit time (PID
  reused) are dropped again. The log starts while the installer is
  suspended and stops after the second snapshot, so late writes count.
- **Matching** is by kind (key added - created key, value added/changed -
  set value, ...), key path and value name, case-insensitive. Writes that
  left no listed change are listed separately (capped at 500).
- **Releases.** `VERSION` is the single source; release builds get it via
  `-ldflags -X main.version`, every other build says `dev` (the commit is in
  `/version` either way). Merging a new version to main makes the Release
  workflow create tag + release (sessions can't push tags); an existing tag
  means nothing is published, so pushes that only touch the changelog are
  safe. The packages are built once on Linux (`tools/release`, stdlib only),
  checked on a Windows runner (checksums, `regwatch.exe version`,
  `Install-RegWatch.ps1 -PreflightOnly`) and the same files are published,
  never rebuilt. Zips are reproducible (sorted entries, entry time = commit
  time, `-trimpath`) so anyone can rebuild a tag and compare `SHA256SUMS`.
  Only amd64 and arm64: the ETW consumer is 64-bit only. The install script
  sits next to `regwatch.exe` in the zip because its default `-Binary` is the
  current folder. No code signing yet (needs a certificate; SmartScreen will
  warn on first start).
- **Report on phones.** Below 600 px each change row becomes a stacked block
  (kind and type, value name, then Old and New with a label) instead of a
  five-column table, so values wrap at full width. CSS only, no script, so
  the report stays one static file. A missing side (Old of an added value)
  is hidden by class, not by `:empty`: an empty string is a real value and
  shows as "(empty)".

- **Folders: listings, not file events.** Like the registry, folders are
  compared from a listing before and after the session, so changes made by
  services (MSI) and anything an event log would lose are caught. Only
  folder paths are kept from the first listing: 64-bit FNV hashes in a
  sorted slice (a few MB for a whole drive) plus a gzip list file in the
  work folder, streamed back to find deleted folders. New folders are
  reported topmost only, measured (files, subfolders, bytes) during the
  second listing. Files added to folders that already existed are not
  tracked.
- **Where installers write, not the whole drive.** Defaults:
  `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%` and
  `%SystemDrive%\Users` in full, plus the shallow root `%SystemDrive%\*`
  (only the top-level folders are recorded; a new one is measured in full,
  a deleted one listed, changes inside existing ones are not seen; a child
  that is a root of its own is left to that root). Always left out:
  `%SystemRoot%`, `$Recycle.Bin`, `System Volume Information`,
  `$WinREAgent`, `Recovery` and RegWatch's own work and report folders.
  The first listing runs next to `reg save` while the installer is
  suspended; a limit (default 2 min, 5 s to 30 min) stops it, and then
  folders are not tracked in that session instead of keeping the installer
  paused. The second listing past the limit gives a partial result without
  deletions. Measured on a GitHub Windows runner (`TestLiveSystemDrive`,
  whole C:): 168,371 folders, 14 unreadable (Defender ATP,
  CapabilityAccessManager, SystemData); the first listing took 7 min 39 s
  with a cold disk cache, the second 6.4 s.
- **Warm-up instead of a longer pause.** Since the cold cache is the
  problem, the watch loop lists the same folders in the background (no
  hashes, no file) when it starts and whenever the last listing or session
  is older than `folders.warm_up` (default 3 h, 10 min to 24 h, 0 off). The
  walk runs on a locked OS thread in `THREAD_MODE_BACKGROUND_BEGIN`, so its
  I/O has very low priority. A beginning session cancels it (`Deps.OnBegin`,
  before the installer is suspended) so it never competes with the real
  first listing. Measured on the runner: the default roots hold 122,535 of
  the drive's 168,000 folders (Program Files with the SDKs dominates there)
  and took 4 min 20 s cold, 5.4 s warm; after a background warm-up of the
  whole drive (2 min 6 s, partly warm by then) a full listing took 6.9 s.
  So the warm-up, not the narrower roots, is what keeps the pause short.
  Not chosen for now: listing without pausing the installer
  and catching folders created meanwhile from ETW Kernel-File events; that
  can come with the Kernel-File log that names the creating process.
- **Folder event log: attribution, not detection.** Like the registry log,
  `Microsoft-Windows-Kernel-File` only says who created a new folder; the
  listings decide what changed. It runs in its own real-time session while
  a session runs, with only the Create and OperationEnd keywords
  (`0x80 | 0x40`). A folder was created when a Create request with
  `FILE_DIRECTORY_FILE` and disposition create or open-if (top byte of
  `CreateOptions`) ends with `FILE_CREATED`; request and result are paired
  by IRP address in either order (they can sit in different CPU buffers),
  two generations of 8,192 entries each. The provider reports every file
  open on the system, so the payload is read from its fixed 64-bit layout
  instead of through TDH; `TestFileRawMatchesTDH` compares both on the CI
  runner. Kernel paths are mapped to drive letters, and both the logged and the
  listed paths are compared with 8.3 short names (`RUNNER~1`) expanded: a
  process or a configured root may use either form. A new folder
  names the processes that created exactly it; when none did, those that
  created folders inside it are listed as partial creators. PID windows and
  the replay ring are shared with the registry log (`internal/pidwin`).
  Both logs count as started only once their first event arrived (at most
  3 s): a real-time session drops events that come before ProcessTrace has
  attached, and the live test lost folders created right after an earlier
  "ready".
  Not covered: folders moved into place by a rename, and deleted folders.
- **Links and unreadable folders.** Reparse points (junctions such as
  `Application Data`, symbolic links, mount points) are never followed and
  never counted as files. A folder that cannot be read in either listing
  is skipped in both, with everything below it, so an access problem never
  looks like a new or deleted tree.
- **cleanup.ps1 instead of acting.** As with `undo.reg`, RegWatch only
  writes the script. It is a dry run unless `-Apply`, moves folders to the
  Recycle Bin through `SHFileOperation` (`FOF_ALLOWUNDO`, no UI, so it never
  waits on a dialog), and skips folders that are gone, became links, changed
  since the report (count and size measured the same way as RegWatch:
  links not followed) or are drive roots, system or profile folders. UTF-8
  with BOM, so Windows PowerShell 5.1 reads non-ASCII paths; apostrophes,
  typographic ones included, are doubled in the quoted paths. Tested on
  PowerShell 5.1 and 7 in CI, and in the end-to-end tests on a real report.

- **Environment variables from the snapshots.** Persistent variables live
  in `HKLM\SYSTEM\ControlSet00n\Control\Session Manager\Environment` and
  `HKU\<SID>\Environment`, which are in the saved hives already, so no
  extra watcher: `report.EnvChanges` reads the kept changes of those keys
  as variables (`environment` in report.json, schema 1, field added). They
  stay in `changes` too; the snapshots are the truth and the undo comes
  from there. List variables (`PATH`, `PATHEXT`, `PSModulePath`, ... or any
  value with `;`) are compared entry by entry, case-insensitively and
  ignoring empty entries and a trailing `\`, because an installer that
  appends one folder to a 2 KB `Path` should not show as one unreadable
  changed value. Order changes are flagged, since `PATH` order decides
  which program runs. `Volatile Environment` is not saved by `reg save`
  and per-process variables are never persistent, so neither is tracked.

## Next steps

1. Code signing for the release binaries.
2. Maybe: list folders without pausing the installer and catch folders
   created meanwhile from the folder event log; attribute renamed-in and
   deleted folders too.
