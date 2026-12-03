# regwatch

RegWatch documents what an installer does to the Windows registry. It notices
when an installer starts, saves the relevant hives before the installer can
write anything, saves them again when the install has finished, and produces a
report of every added, changed and deleted key and value, plus a `.reg` file
that reverts them.

> **Status:** early development. The offline part (hive parser, diff, noise
> filter, reports, undo file, `regwatch diff`) and the watcher in the
> foreground (`regwatch run`) work and are tested end to end on Windows. The
> Windows service with its local settings page is being built; see
> [docs/design.md](docs/design.md).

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
   `report.json` (versioned schema, fields are only ever added) and `undo.reg`.

No kernel driver is involved: nothing to sign, no risk of a blue screen.

## Watching installs

In an elevated prompt:

```powershell
regwatch run
```

Every detected install gets a folder under `%ProgramData%\RegWatch\reports`
with `report.html`, `report.json` and `undo.reg`. Flags:

| Flag | Meaning |
|---|---|
| `-data DIR` | data directory instead of `%ProgramData%\RegWatch` |
| `-grace 15s` | wait after the last process exited before the second snapshot |
| `-max-duration 1h` | end a session that never finishes |
| `-once` | exit after the first report |
| `-keep-hives` | keep the raw snapshot files under `DIR\work` |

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

The tests build sample hives in memory (`internal/hive/hivetest`), so they run
on Linux, macOS and Windows. CI additionally reads the same sample hives with
[regipy](https://github.com/mkorman90/regipy), an independent parser, to make
sure they really follow the hive format.

`scripts/Install-RegWatch.ps1` installs or upgrades the service with
preflight checks and a full rollback on failure; its tests run with Pester on
Windows PowerShell 5.1 and PowerShell 7.

## Disclaimer

RegWatch reads the registry and, during a monitored install, briefly suspends
the installer process. Importing an `undo.reg` file changes the registry and
can break software or Windows itself if the file is wrong for the system it is
imported on. The software is provided as is, without warranty of any kind
(see [LICENSE](LICENSE)); use it at your own risk.

## License

[MIT](LICENSE)
