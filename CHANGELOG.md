# Changelog

Entries for the next release go under "Unreleased". To release, rename that
heading to the new version and put the same version into `VERSION`; merging
to main then creates the tag and the GitHub release.

## Unreleased

- Environment variables: the report has a new "Environment variables"
  section (and `environment` in `report.json`, schema 1, field added)
  listing the machine and user variables the session added, changed or
  deleted. For list variables like `Path` it shows only the entries that
  were added or removed, and flags a changed order. The registry log names
  the process that set them. `undo.reg` says that it restores variables and
  that running programs need a restart or a new sign-in to see them;
  `regwatch diff` prints one `env` line per variable.

## 0.2.0 - 2026-12-04

- Folders: optional folder event log (setting `folders.log` on the Folders
  page, `regwatch run -folder-log`): ETW `Microsoft-Windows-Kernel-File`
  runs during a session and every new folder gets the session processes
  that created it (`creators`, "by ..." in `report.html`; `~` when a process
  only created folders inside it). A `folders.log` section counts the events
  and lists new folders that left no listed change. JSON schema 1, fields
  added. Off by default.
- Folders: the default roots are now `%ProgramFiles%`,
  `%ProgramFiles(x86)%`, `%ProgramData%`, `%SystemDrive%\Users` and the
  new shallow root `%SystemDrive%\*` (a root ending in `\*` records only
  the folders directly in it) instead of the whole system drive. Saved
  settings keep their roots.
- Folders: background warm-up between sessions (`folders.warm_up`, default
  every 3 h, also at start, background I/O priority, stopped when an install
  begins), so the first listing of a session reads from the cache instead of
  the disk (on a CI runner 7m39s cold vs. 6.4s warm). Shown on the overview
  page and as `regwatch_folder_warm_up_*` metrics.
- HTML report: change rows stack on phones (below 600 px) instead of
  squeezing the value columns; empty string values show as "(empty)".
- HTML report: the registry event log, "Writes without a listed change",
  Processes and Compared hives tables also stack on phones, so nothing
  scrolls sideways at 390 px. Fixes the phone view hiding the Key column of
  unmatched writes; the command line of processes is now shown there too.
- Folders: before and after each session every folder on the system drive
  is listed (editable roots, exclusions, time limit and folder noise rules
  on the new Folders settings page). The report lists new folders (topmost,
  with files, subfolders and size) and deleted folders; `report.json` gets a
  `folders` section (schema 1, field added). Each report has a
  `cleanup.ps1` that moves the new folders to the Recycle Bin (dry run
  unless `-Apply`; skips changed folders unless `-Force`). `regwatch run`
  gets `-folders`, `-folders-root` and `-folders-limit`.

## 0.1.0

- Read-only hive parser (regf) with protection against corrupt hives.
- Offline diff of hive snapshots, noise filter with editable rules.
- Reports: JSON (schema 1), self-contained HTML, undo `.reg`.
- `regwatch diff`, `regwatch dump`, `regwatch noise-defaults`.
- Detection rules and session tracker; snapshots via `reg save`; process suspend/resume.
- `scripts/Install-RegWatch.ps1`: install/upgrade with rollback.
- ETW consumer for `Microsoft-Windows-Kernel-Process` (process start/stop,
  DOS image path, command line).
- `regwatch run` watches process starts and writes reports; flags `-data`,
  `-grace`, `-max-duration`, `-once`, `-keep-hives`.
- End-to-end test on the Windows CI runner with a fake installer.
- `regwatch service`: Windows service (Service Control Manager protocol via
  `syscall`), log file `regwatch.log` with rotation.
- Local web UI (default `127.0.0.1:8765`, console `127.0.0.1:8766`): overview,
  reports, log, editable detection rules, noise rules, grace period, end mode,
  maximum duration, retention and snapshot keeping; theme auto/light/dark.
- `/healthz`, `/version`, `/metrics` (Prometheus), JSON API.
- Settings in `settings.json` (schema 1), applied between sessions; reports
  older than the retention period are deleted hourly.
- `regwatch run -listen`; `-grace`, `-max-duration`, `-keep-hives` now
  override the saved settings for one run.
- `Install-RegWatch.ps1` passes `-data` and `-listen` to the service and
  restarts it when it stops with an error.
- End-to-end test that installs, uses and stops the real service on CI.
- Optional registry event log (setting `registry_log`, `regwatch run
  -registry-log`): ETW `Microsoft-Windows-Kernel-Registry` runs during a
  session and the report names the process that wrote each change
  (`writers` per change, `registry_log` summary with unmatched writes; JSON
  fields added, schema stays 1).
- Releases: `VERSION` holds the version; merging a new version to main makes
  CI create the tag and a GitHub release with reproducible zips for Windows
  amd64 and arm64 (`regwatch.exe`, `Install-RegWatch.ps1`, licence, docs)
  plus `SHA256SUMS`.
