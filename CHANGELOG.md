# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] - 2026-12-08

### Upgrade notes

- `list`, `restore` and `rotate` now fail with `database not found` when `--db` does not exist, instead of creating an empty database.
- `rotate` upgrades pre-1.1.0 snapshots to the project/config-bound format. After rotating, versions older than 1.1.0 can no longer restore them (the `.bak-*` copy is unchanged).

### Added

- Regression tests for rotating pre-1.1.0 snapshots and for treating a missing database as first use. (F29)

### Changed

- The CI workflow test parses the YAML properly, and the signal-cleanup test no longer relies on a fixed sleep. (F22)
- The duplicate schema-inspection loops in the store share one helper. (F27)
- CI pins `actions/checkout` and `actions/setup-go` to commit SHAs and `govulncheck` to v1.10.0. (F21)

### Fixed

- A missing row is recognised even if the error is wrapped. (F18)
- Corrected comments about where the legacy scrypt parameters came from. (F19)
- The Doppler CLI version check accepts pre-release and build suffixes, and reports why parsing failed. (F20)
- `rotate` waits for a concurrent writer instead of failing with `SQLITE_BUSY`. (F23)
- A mistyped `--db` no longer creates an empty database on `list`, `restore` or `rotate`. (F24)
- `rotate` binds pre-1.1.0 snapshots to their project and config. (F25)
- `restore` removes its decrypted temp file on `SIGHUP`, such as a dropped SSH session. (F26)
- A failed passphrase check names the database and suggests the `.bak-*` copy. (F28)

## [1.1.0] - 2026-11-10

### Fixed

- `backup` now verifies the supplied passphrase against the most recent existing snapshot before writing anything, so a changed or mistyped passphrase fails the run instead of silently storing snapshots that can never be decrypted. The interactive prompt also asks for confirmation on first use (when the database has no salt yet), so a typo can't quietly become the database's passphrase (F09).
- Snapshots written in the same second are ordered consistently: snapshot queries tie-break on `id`, so restore and `list` always pick the newest snapshot rather than an arbitrary older one (F10).
- The `doppler` CLI is invoked with a 2-minute per-call timeout, so a hung process (network stall, interactive login prompt, auth refresh) can no longer block a backup or restore run forever (F11).
- `restore` prints a warning to stderr when `/dev/shm` is unusable and decrypted secrets are written to the OS temp dir instead (F12).
- `list` no longer loads every snapshot's encrypted payload into memory: `ListSnapshots` returns metadata only, and a new `Store.NewestSnapshot` gives the passphrase checks the one row they need (F14).
- Snapshot ciphertexts are bound to their project/config through AES-GCM additional authenticated data, so a row swapped between configs in the database no longer decrypts and uploads the wrong secrets on restore. A new `snapshots.format` column tags new rows as AAD-bound; existing rows keep decrypting under the legacy unbound format and are not upgraded by `rotate` (F15).
- `rotate` no longer leaves a stale `.bak-<ts>` copy of the database beside it when given a wrong `--old-passphrase`: it trial-decrypts one snapshot before copying (F16).
- `store.Open` builds the SQLite DSN as a `file:` URI, so a `--db` path containing `?` or `#` opens the same file that was pre-created and chmod'd instead of being truncated at those characters (F17).

## [1.0.3] - 2026-10-06

### Fixed

- The Release workflow's uploads failed with `HTTP 422: Cannot upload assets
  to an immutable release` because the repo has immutable releases enabled and
  v1.0.2's Release was published before any binaries were attached. The
  `release` job now creates the Release as a draft, the build matrix attaches
  binaries to the draft, and a new `publish` job publishes it only after every
  build succeeds. v1.0.2 was published with no binaries; v1.0.3 is the first
  release shipped this way.

## [1.0.2] - 2026-10-06 (withdrawn)

> Withdrawn: the release workflow could not attach binaries, so the GitHub
> Release and the `v1.0.2` tag were deleted. Its changes shipped in 1.0.3.

### Fixed

- The Release workflow failed with `release not found` on a tag push when no
  GitHub Release had been created by hand. A new `release` job now creates the
  Release (with generated notes) if missing, and the build matrix waits on it.
- Release matrix uses `fail-fast: false`, so one failing target no longer
  cancels the other builds.

## [1.0.1] - 2026-10-05 (withdrawn)

> Withdrawn: the release workflow failed and no Release was ever published, so
> the `v1.0.1` tag was deleted. Its changes shipped in 1.0.3.

### Added

- A `Vuln` CI step running `govulncheck ./...` after vet/fmt/test, so
  vulnerabilities reachable from this code fail the build instead of only
  being catchable via the manually installed `govulncheck` (Dockerfile.dev-go).
- Test coverage for the case where `backup`/`restore` can't determine
  the installed doppler CLI version (e.g. the binary is missing from `PATH`);
  the version check's error path is now exercised instead of going untested.
- A `.golangci.yml` that scopes `errcheck` instead of leaving it noisy: the
  deferred-close idiom (`(*os.File).Close`, `database/sql` `Rows.Close`,
  `Tx.Rollback`, `DB.Close`) is exempt, as is test cleanup, so an unchecked
  error that matters stands out. `golangci-lint run ./...` now reports 0 issues
  (it was 55, all `errcheck`; the default output hides all but 3 identical
  messages, so it showed 30).

### Changed

- Bumped the Go directive to 1.26.6 and `golang.org/x/crypto` to v0.56.0,
  clearing all `govulncheck` advisories except the unmaintained
  `x/crypto/openpgp` package, which is not imported and has no fixed
  version. `DeriveKey` output is unchanged, so existing databases still
  decrypt.

### Fixed

- Corrected a CLAUDE.md note that wrongly attributed `godocs/` to `build.sh`;
  it is generated by `godocs.sh`.
- `build.sh`'s header comment no longer claims the script "always builds and
  installs the executable to $HOME/Executables"; that install step was removed
  earlier and the script only vets, tests, and builds to `bin/` now.
- The SQLite database is now opened with a 5s `busy_timeout`, so an
  overlapping run (e.g. cron firing while the previous backup is still
  writing) waits briefly for the lock instead of failing immediately
  with "database is locked".
- `restore` now falls back to the OS default temp dir when the plaintext
  temp file can't be created in the memory-backed directory — that
  directory existing doesn't guarantee it's usable (it can be read-only,
  full, or mounted with restrictive permissions in a container or CI
  sandbox), and the restore previously aborted outright in that case.
- `godocs.sh`: the `ROOT_PKGS` package listing now carries the same `|| true`
  guard as `INTERNAL_PKGS`, so `set -e` no longer aborts the script if a
  module ever has no non-internal packages.
- `rotate`'s pre-rotation backup now syncs and closes the copy with the errors
  checked, and removes a copy that fails part way. Before, a flush or close
  failure (disk full, quota) was ignored, so a truncated file could be reported
  as "previous database preserved"; now the backup fails and the rotation
  aborts before touching the database.
- `restore` now warns on stderr, naming the file, when it cannot delete the
  decrypted temp file, instead of silently leaving decrypted secrets on disk.
- `restore`'s `--project`/`--config` `MarkFlagRequired` results are explicitly
  discarded (they can only fail on a misspelt flag name, which
  `TestRequiredFlagsEnforced` catches).

## [1.0.0] - 2026-08-03

First stable release, coinciding with the repository going public.

### Added

- GitHub Actions CI workflow (runs `go vet` and `go test ./...` on push/PR)
  and a release workflow that builds and attaches binaries to GitHub
  Releases on tag push.
- README documentation on prebuilt binary downloads, building from source,
  and who this application is suitable for.

### Changed

- Split godoc HTML generation out of `build.sh` into a separate
  `godocs.sh` script; it's no longer part of the production build since
  pkg.go.dev indexes the public module automatically.
- Bumped `actions/checkout` and `actions/setup-go` to v7 in CI workflows.

## [0.10.0] - 2026-07-12

### Fixed

- The backup SQLite database could briefly be created under the process
  umask (e.g. world-readable) before `store.Open` locked it down to
  `0600`. The file is now created at `0600` from the start, closing that
  window.

### Changed

- Consolidated the three passphrase-resolution functions
  (`resolvePassphrase`, `resolveEncryptPassphrase`, `resolveNewPassphrase`)
  into a single shared helper parameterized by a validation function and an
  optional confirmation prompt.
- `dbPath` is no longer a package-level global; it's threaded explicitly
  through the `run*` functions and command constructors, removing a latent
  hazard for future parallel tests.
- Scrypt's legacy "interactive" defaults (`32768`/`8`/`1`), previously
  duplicated across two SQL DDL strings and two test files, are now backed
  by a single named constant.
- De-flaked `TestRestoreCleansUpTempFileOnSignal`: the child process now
  reports its temp file path over a pipe the instant it exists, instead of
  the parent polling for up to 5 seconds.

## [0.9.0] - 2026-07-11

### Added

- Minimum Doppler CLI version check (3.76.0): `backup` and `restore` now
  fail fast with a clear error if the installed `doppler` binary is older
  than this or its `--version` output can't be parsed, instead of hitting a
  confusing JSON-parse error deeper in the run.

## [0.8.0] - 2026-07-11

### Removed

- Default-passphrase fallback (`doppler_backup`): omitting `--passphrase`
  (or `--old-passphrase`/`--new-passphrase` for `rotate`) now prompts
  interactively, or errors when run non-interactively (e.g. cron), instead
  of silently encrypting under a guessable constant.

### Added

- Minimum passphrase length (12 characters) enforced for passphrases that
  encrypt new data (`backup`, `rotate --new-passphrase`). Passphrases used
  only to decrypt existing data (`restore`, `rotate --old-passphrase`)
  remain unrestricted so databases created before this change stay
  restorable.

## [0.7.0] - 2026-07-10

### Changed

- `crypto.DefaultParams()` scrypt work factor raised from `N = 1<<15`
  (scrypt's 2009 "interactive" default) to `N = 1<<17`. KDF parameters
  (`N`/`R`/`P`) are now persisted alongside the salt in the `meta` table
  instead of hardcoded, so each database re-derives its key with whatever
  parameters it was actually created under. Pre-existing databases are
  backfilled to the old constants (`32768/8/1`) on open, so already-stored
  snapshots keep decrypting without requiring `rotate`; only new databases
  (or ones that go through `rotate`) get the stronger work factor.

## [0.6.0] - 2026-07-10

### Changed

- `restore`'s decrypted-secrets temp file now prefers `/dev/shm` (tmpfs)
  over disk when available, and a `SIGINT`/`SIGTERM` handler removes it
  if the process is interrupted mid-restore. `SIGKILL`/hard crashes can
  still leave it behind — documented in the README.
- Deduplicated salt-reading in `internal/store` (`readSalt()` shared by
  `EnsureSalt`/`CurrentSalt`) and store-open-plus-key-derivation in
  `cmd/doppler-backup` (`openStoreAndKey()` shared by `backup`/`restore`).
- Bumped `go` directive to 1.26.5 and `golang.org/x/crypto` to v0.54.0
  (pulling `golang.org/x/term` to v0.45.0 and `golang.org/x/sys` to
  v0.47.0), closing two disclosed-but-unreached Go stdlib CVEs.

### Removed

- Vestigial `/doppler-backup` rule from `.gitignore`; the Makefile has
  always built to `bin/doppler-backup`, already covered by `/bin/`.

## [0.5.0] - 2026-07-10

### Added

- Interactive passphrase prompt: `--passphrase` (and
  `--old-passphrase`/`--new-passphrase` for `rotate`) are no longer
  required flags. When omitted and stdin is a terminal, the CLI prompts
  for the passphrase without echoing input; `rotate`'s new passphrase is
  confirmed by prompting twice. A blank prompt entry, or a
  non-interactive stdin (e.g. cron) without the flag, falls back to a
  fixed default passphrase (`doppler_backup`) so existing scripted usage
  keeps working unattended.

### Changed

- `make build`/`make install` now stamp a real version via
  `-ldflags -X main.Version=...` (derived from `git describe`), matching
  what `build.sh` already did. Previously the documented `make build`
  path always reported `version dev`.
- `build.sh` is now committed to the repository instead of being
  gitignored, so version injection, vet/test gating, and doc generation
  for releases are reviewable and reproducible. The `$HOME/Executables`
  copy step is now opt-in via `INSTALL_LOCAL=1`.

### Fixed

- `build.sh`'s test-results capture (`testresults/*.json`) no longer
  produces an empty file on a failing test run. It now tees `go test
  -json` output through `pipefail` (previously a plain `sh` redirect
  couldn't trip `set -e` on failure) and only creates the results file
  after `go vet` passes.

## [0.4.0] - 2026-07-09

### Changed

- `list` command's timestamp column header now reads `TAKEN AT (UTC)` to
  make clear the recorded snapshot time is in UTC.

## [0.3.0] - 2026-07-09

### Added

- Test coverage across all packages: `internal/crypto` (encrypt/decrypt
  round-trips, key derivation, tamper/wrong-key failures), `internal/store`
  (salt persistence, snapshot CRUD, file permissions), `internal/doppler`,
  and the `backup`/`restore`/`rotate` CLI orchestration logic. Small,
  behavior-preserving dependency-injection seams were added to
  `doppler.Client` and `cmd/doppler-backup` so these can be tested with
  fakes instead of a real `doppler` binary.

## [0.2.0] - 2026-07-09

### Added

- `rotate` command to re-encrypt every stored snapshot under a new
  passphrase, invalidating the old one. Rotation runs inside a single
  transaction (all-or-nothing) and copies the database to a timestamped
  `.bak` file before making changes as a safety net.

## [0.1.0] - 2026-07-08

### Added

- Initial release: `backup`, `restore`, and `list` commands for
  snapshotting and restoring Doppler secrets to/from a local
  AES-256-GCM-encrypted SQLite database.
- Version injection for production builds via `build.sh`.
- README with usage instructions and MIT license.

[1.2.0]: https://github.com/johndotmcgann/doppler-backup/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/johndotmcgann/doppler-backup/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/johndotmcgann/doppler-backup/compare/v1.0.0...v1.0.3
[1.0.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.10.0...v1.0.0
[0.10.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/johndotmcgann/doppler-backup/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/johndotmcgann/doppler-backup/releases/tag/v0.1.0
