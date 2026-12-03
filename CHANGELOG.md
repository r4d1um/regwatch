# Changelog

## Unreleased

- Read-only hive parser (regf) with protection against corrupt hives.
- Offline diff of hive snapshots, noise filter with editable rules.
- Reports: JSON (schema 1), self-contained HTML, undo `.reg`.
- `regwatch diff`, `regwatch dump`, `regwatch noise-defaults`.
- Detection rules and session tracker; snapshots via `reg save`; process suspend/resume.
- `scripts/Install-RegWatch.ps1`: install/upgrade with rollback.
