# regwatch

RegWatch documents what an installer does to the Windows registry. It notices
when an installer starts, saves the relevant hives before the installer can
write anything, saves them again when the install has finished, and produces a
report of every added, changed and deleted key and value, plus a `.reg` file
that reverts them. It also lists the folders the install created or deleted,
with a PowerShell script that moves the new ones to the Recycle Bin for a
later cleanup.

> **Status:** early development; releases are on the
> [Releases page](https://github.com/r4d1um/regwatch/releases). The offline part (hive
> parser, diff, noise filter, reports, undo file, `regwatch diff`), the
> watcher in the foreground (`regwatch run`) and the Windows service with its
> local web UI (`regwatch service`) work and are tested end to end on Windows;
> see [docs/design.md](docs/design.md).

## How it works

1. **Detect** – ETW (`Microsoft-Windows-Kernel-Process`) reports every process
   start. Rules decide whether it is an installer (`setup*.exe`, `msiexec /i`,
   Inno/NSIS uninstallers, `winget install`, …). Rules are editable; any program
   can be watched, installers are just the default set.
2. **Freeze and snapshot** – the installer is suspended, `HKLM\SOFTWARE`,
   `HKLM\SYSTEM` and the hives of logged-on users are saved with `reg save`,
   then the installer is resumed.
3. **Follow** – child processes join the session, and so does the Windows
   Installer service (`msiexec /V`), because MSI writes come from the service,
   not from the process that started the install.
4. **Second snapshot** – after the last process exited (plus a grace period)
   the hives are saved again.
5. **Diff** – both snapshots are compared offline by a pure Go hive parser.
   Background noise (Defender signatures, DHCP leases, Explorer MRU lists, …) is
   filtered by editable rules but still listed separately in the report.
6. **Report** – `report.html` (self-contained, no external resources),
   `report.json` (versioned schema, fields are only ever added), `undo.reg`
   and `cleanup.ps1`.
7. **Who wrote it (optional)** – with the registry event log turned on,
   ETW (`Microsoft-Windows-Kernel-Registry`) records the writes of the
   session's processes while the session runs, and the report names the
   process next to each change (`by msiexec.exe (5040)`). It is a hint on
   top of the snapshots, which stay the source of truth. Off by default,
   because the provider reports every registry write on the system while
   a session runs.
8. **Folders** – next to each registry snapshot, every folder on the system
   drive is listed (Windows itself, the Recycle Bin and System Volume
   Information left out; links are never followed). Comparing both listings
   gives the new folders (topmost only, with files, subfolders and size)
   and the deleted ones.
9. **Environment variables** – variables set with `setx`, the System
   Properties dialog or an installer are registry values
   (`Session Manager\Environment` for the machine, `HKU\<SID>\Environment`
   for the user), so the snapshots already catch them. The report lists
   them in their own section: added, changed and deleted variables, and for
   lists like `Path` only the entries that came or went (or "reordered").
   `undo.reg` restores them; running programs see the old values only after
   they restart or you sign out and in.

No kernel driver is involved: nothing to sign, no risk of a blue screen.

## Watching installs

### Download

Each release has a zip per architecture (`regwatch-<version>-windows-amd64.zip`,
`...-arm64.zip`) with `regwatch.exe`, `Install-RegWatch.ps1`, this README,
the changelog and the licence, plus `SHA256SUMS`. Check the download with
`Get-FileHash .\regwatch-<version>-windows-amd64.zip` against that file. The
zips are reproducible: building the same tag with the same Go version
(`go run ./tools/release -out dist` with `SOURCE_DATE_EPOCH` set to the commit
time) gives the same checksums.

### As a service

In an elevated PowerShell, in the unpacked folder:

```powershell
./Install-RegWatch.ps1                       # -Upgrade to replace a version
```

From a checkout, pass the binary: `./scripts/Install-RegWatch.ps1 -Binary .\regwatch.exe`.

The script copies the binary to `%ProgramFiles%\RegWatch`, creates
`%ProgramData%\RegWatch` (readable by SYSTEM and Administrators only, because
snapshots can hold secrets), registers the `RegWatch` service with restart on
failure, starts it and checks `/healthz`; anything that fails is rolled back.

Every detected install gets a folder under `%ProgramData%\RegWatch\reports`
with `report.html`, `report.json` and `undo.reg`. The service logs to
`%ProgramData%\RegWatch\regwatch.log`.

### Web UI

The service serves a local page on <http://127.0.0.1:8765/>:

- **Overview** – watcher state, stored reports, running session, errors.
- **Reports** – every report with its change counts; open the HTML report,
  the JSON or download the undo file.
- **Sessions & retention** – end mode (whole process tree or only the
  matched installer), grace period, maximum session length, how many days
  reports are kept, whether raw snapshots are kept, whether the registry
  event log names the writing process of each change.
- **Detection rules** and **Noise rules** – add, edit, reorder, disable.
- **Log** – the last 500 log lines.

Settings are saved to `%ProgramData%\RegWatch\settings.json` and applied when
no session is running. Theme: auto, light or dark.

![Overview (sample data)](docs/screenshots/overview-light.png)

The page has no login. It only answers requests for `localhost`/`127.0.0.1`
(this blocks DNS rebinding), refuses cross-origin writes and loads nothing
from other servers; keep it on the loopback address.

Endpoints for monitoring:

| Path | Content |
|---|---|
| `/healthz` | `{"status":"ok"}`, or HTTP 503 with a reason when the ETW source stopped or the loop hangs |
| `/version` | version, commit, Go version |
| `/metrics` | Prometheus text: events, sessions, reports, errors, running session, stored reports, ... |
| `/api/status`, `/api/settings` (GET/PUT), `/api/reports`, `/api/log` | what the page uses |

### In a console

```powershell
regwatch run
```

Runs the same watcher in the foreground (Ctrl+C stops) with its own web UI on
<http://127.0.0.1:8766/>, so it works next to an installed service. It uses
the saved settings from the data directory; flags override them for this run
only:

| Flag | Meaning |
|---|---|
| `-data DIR` | data directory instead of `%ProgramData%\RegWatch` |
| `-listen ADDR` | web UI address (`""` turns it off) |
| `-grace 15s` | wait after the last process exited before the second snapshot |
| `-max-duration 1h` | end a session that never finishes |
| `-once` | exit after the first report |
| `-keep-hives` | keep the raw snapshot files under `DIR\work` |
| `-registry-log` | log registry events and name the writing process of each change |
| `-folder-log` | log file events and name the process that created each new folder |

### Which process wrote a change

With the registry event log on, every change gets a `writers` list in
`report.json` (PID, image, number of writes) and a "by ..." line in
`report.html`; a `registry_log` section counts the events and lists writes
that left no change (a value rewritten with the same data, a key created and
deleted again). A writer marked `~` (`"partial": true`) was matched by the end
of the key path only: the process opened the parent key before the log
started, so the start of the path is unknown.

![Report with writers (sample data)](docs/screenshots/report-writers-light.png)

### Folders and cleanup.ps1

The Folders page of the web UI sets what is listed, what is left out, the
longest time one listing may take (default 2 minutes), how often the folders
are warmed up between sessions (default every 3 hours) and folder noise rules
(MSI rollback, error reporting, shell caches, …). By default RegWatch lists
`%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%` and
`%SystemDrive%\Users` in full, plus `%SystemDrive%\*`: a root ending in `\*`
records only the folders directly in it, so a new `C:\Tool` is still found
and measured without listing the rest of the drive.

The installer stays paused while the first listing runs (at the same time as
the registry snapshot); how long that takes depends on the number of folders
and the disk cache: on a CI runner with 168,000 folders on C:\ it took 6 s
with a warm cache, but almost 8 minutes on the first read after boot. So
RegWatch lists the folders once in the background when the service starts
and again whenever the last listing (or session) is older than the warm-up
interval, with background I/O priority, and stops that as soon as an install
begins. If the first listing still takes longer than the limit, folders are
not tracked in that session and the report says so. Folders that cannot be
read are skipped in both listings, so they never show up as new or deleted.
The overview page and `/metrics` (`regwatch_folder_warm_up_*`) show the last
warm-up.

With "Show which process created each new folder" on (setting
`folders.log`, off by default), every new folder gets a `creators` list in
`report.json` and a "by ..." line in `report.html`, from ETW file events
during the session. A creator marked `~` only created folders inside it
(the folder itself existed when the log started or was made by a process
outside the session). A `folders.log` section counts the events and lists
new folders of the session's processes that left no listed change, such as
temporary folders removed again.

Each report then has a `cleanup.ps1`:

```powershell
powershell -ExecutionPolicy Bypass -File cleanup.ps1          # dry run: shows what it would do
powershell -ExecutionPolicy Bypass -File cleanup.ps1 -Apply   # moves the new folders to the Recycle Bin
```

It skips folders that are gone, have become links, or whose content changed
since the report (file count or size; `-Force` removes them anyway), and
never touches deleted folders, noise, system or profile folders. Folders in
Program Files or ProgramData need an elevated PowerShell. RegWatch never
runs it by itself. In the console, `-folders=false`, `-folders-root
"C:\Program Files;D:\Apps"` and `-folders-limit 5m` override the settings
for one run.

![Folders in a report (sample data)](docs/screenshots/report-folders-light.png)

![Folders settings (sample data)](docs/screenshots/ui-folders-light.png)

## Comparing snapshots by hand

`regwatch diff` works on any platform with hive files written by `reg save`:

```powershell
reg save HKLM\SOFTWARE before-sw.hiv /y
# ... install something ...
reg save HKLM\SOFTWARE after-sw.hiv /y
regwatch diff -out report "HKLM\SOFTWARE=before-sw.hiv,after-sw.hiv"
```

Several `MOUNT=BEFORE,AFTER` pairs can be given at once. Flags:

| Flag | Meaning |
|---|---|
| `-out DIR` | where `report.json`, `report.html` and `undo.reg` go (default `.`) |
| `-noise FILE` | JSON file with noise rules instead of the built-in ones |
| `-no-noise` | keep everything |

`regwatch noise-defaults` prints the built-in rules as a starting point for
your own file; `regwatch dump HIVE` prints a hive's content.

### Noise rules

```json
[
  { "name": "bam-usage", "key": "HKLM\\SYSTEM\\ControlSet*\\Services\\bam\\**" },
  { "name": "dhcp-lease", "key": "HKLM\\SYSTEM\\**\\Interfaces\\*", "value": "Lease*" }
]
```

`*` and `?` match inside one path segment, `**` matches any number of segments.
Matching is case-insensitive; `HKEY_LOCAL_MACHINE`/`HKLM` and
`HKEY_USERS`/`HKU` are equivalent. With `value` set, a rule only matches value
changes (`(Default)` is the default value).

## The undo file

`undo.reg` deletes added keys, recreates deleted keys with their values,
deletes added values and restores changed or deleted values with their exact
type and data. It never touches changes that were filtered as noise.

It restores registry content only: files, services that are already running
and key permissions are not restored. Review it before importing it.

## Building and testing

Go 1.24 or newer, no third-party modules.

```sh
go test -race ./...
GOOS=windows GOARCH=amd64 go build -o regwatch.exe ./cmd/regwatch
```

### Releasing

`VERSION` is the only place the version is written down; local builds report
`dev`. To release, rename `## Unreleased` in `CHANGELOG.md` to the new version,
put the same version into `VERSION` and merge to main. The Release workflow
checks both, runs the tests, builds the zips, verifies them on Windows and,
if the tag `v<version>` does not exist yet, creates it and the GitHub release
with that changelog section as notes. Pull requests get the same run without
publishing. A version like `0.2.0-rc.1` becomes a pre-release.

`go run ./tools/demoui` serves the web UI on sample data (sample reports, a
running session) without Windows; `go run ./tools/demoreport -out DIR` writes a
complete report from a simulated install.

The tests build sample hives in memory (`internal/hive/hivetest`), so they run
on Linux, macOS and Windows. CI additionally reads the same sample hives with
[regipy](https://github.com/mkorman90/regipy), an independent parser, to make
sure they really follow the hive format.

`scripts/Install-RegWatch.ps1` installs or upgrades the service with
preflight checks and a full rollback on failure; its tests run with Pester on
Windows PowerShell 5.1 and PowerShell 7.

## Disclaimer

RegWatch reads the registry and, during a monitored install, briefly suspends
the installer process (also while it lists folders). Importing an `undo.reg`
file changes the registry and can break software or Windows itself if the
file is wrong for the system it is imported on; running `cleanup.ps1` with
`-Apply` moves folders to the Recycle Bin, which can break the software
that uses them. Review both first. The software is provided as is, without warranty of any kind
(see [LICENSE](LICENSE)); use it at your own risk.

## License

[MIT](LICENSE)
