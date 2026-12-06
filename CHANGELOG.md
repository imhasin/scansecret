# Changelog

All notable changes to scansecret are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The installed version is derived from git tags.

## [Unreleased]

### Security
- scansecret-core pinned to `41d3980`: fixes quadratic-time regexes in PDF, OOXML and XMP
  extraction, so a crafted document can no longer stall a scan worker for hours.
- Live findings output escapes control characters in file names, archive member names, rule names
  and revealed secrets, so a planted file name cannot inject terminal escape sequences.

## [0.3.0] - 2026-12-04

### Added
- VBA macro extraction (scansecret-core `ff179a1`): macro-enabled Office files (`.xlsm`/`.docm`/`.pptm`,
  legacy `.xls`/`.doc`/`.ppt`) now have their VBA module source decompressed and scanned, so a
  credential in `ThisWorkbook` or `AutoOpen` is flagged, with `found in vba:<module>` in the
  finding's notes. Bounded against hostile documents; no new dependency.

### Changed
- scansecret-core pinned to the 0.5.0 release commit (`160cb62`), the same code as the VBA merge (`ff179a1`) plus docs.
- scansecret-core 0.4.1: fewer false positives (unattend.xml pass names, Office document
  properties) and new hits (UltraVNC `passwd`/`passwd2`, passwords in image EXIF/XMP text, real
  documents under `Docs\` folders no longer demoted). No detection lost versus 0.4.0.

## [0.2.1] - 2026-12-02

### Fixed
- The CLI could hang after printing results when run under a parent that captures its output
  (roughly 1 run in 3 with `--procs > 1`): process-pool workers outlived the `os._exit` at the
  end of the run and held the output pipe open. The pool is now shut down, and any worker
  still alive is terminated, before the CLI exits. Regression test runs the CLI 5 times with
  captured output.

### Changed
- scansecret-core pinned to 0.4.0 (commit `1f6ab28`): 26 new rules and decoding passes for credential shapes found
  in public penetration-test write-ups (reg query output, Redis, notes blocks, `.pgpass`,
  `.netrc`, CliXml, phpass/DES-crypt hashes, multi-layer base64, VNC registry passwords), and
  recovered plaintext in finding notes is masked unless `--reveal`.

## [0.2.0] - 2026-12-02

Minor release. The default scan is much deeper and reports more, but every 0.1.0 flag still
exists with the same meaning, and the JSON schema is unchanged. The scan reads a local
filesystem, so the deeper default adds local CPU time, not load on anyone else's system.

### Changed
- Deep by default: `--mode deep`, binary strings-carving on, every severity reported
  (`--min-severity info`), and one detection process per CPU up to 8 (`--procs -1`).
  `--mode normal|quick`, `--no-scan-binaries`, `--no-deep-entropy`, `--min-severity` and
  `--procs 0` narrow it.
- scansecret-core moved from the 0.1.0 extraction to `v0.3.0` (chpasswd pairs,
  prompt-adjacent passwords, JPEG Huffman-table false positive and docx-bomb fixes), pinned by
  release tag instead of a commit SHA.
- README trimmed to install, how it works, why it exists and a docs link; the manual,
  methodology, benchmark, security review and development notes move to a MkDocs site in
  `docs/`. The old README benchmark table described the pre-0.2.0 default and is dropped; the
  docs link the reproducible results instead.

### Added
- `--no-deep-entropy` and `--no-scan-binaries`.
- CI on Python 3.9-3.13 with an 80% coverage gate; `make benchmark` scores the default and
  each narrowing profile against detect-secrets (`bench/METHODOLOGY.md`).
- `LICENSE` file (MIT, as `pyproject.toml` already declared).

### Security
- The extracted-text cap in scansecret-core 0.3.0 stops an inflating Office file from
  holding a worker past `--file-timeout`.
- Workflows: the new docs workflow runs with `contents: read`; Pages write only on its deploy job.

## [0.1.0] - 2026-12-02

First release under the scansecret name (it started the same day as the unreleased
`fs-sharesift`).

### Changed
- Renamed from `fs-sharesift` to **`scansecret`** (package, command, and repo).
- Repointed from the old `sharesift-core` (a subdirectory of `smb-sharesift`) to the new,
  standalone **`scansecret-core`** repo/package. Its own directory walker (`walk.py`) moved
  into `scansecret_core.adapters.filesystem` (shared with `smb-sharesift`'s SMB walker as a
  sibling "source adapter" feeding the same detector pipeline) rather than staying a second,
  tool-local copy; this repo now only keeps the thin CLI/orchestration/report-formatting layer.

### Added
- Initial release: a standalone filesystem secret scanner built on `scansecret-core`
  (the detection engine factored out of `imhasin/smb-sharesift`), reusing every one of
  its capabilities (text/config/script/Office/PDF/zip-archive scanning, image EXIF/XMP
  and PDF/Office metadata extraction, binary strings-carving, the validator/entropy/
  context scoring pipeline, zip-slip/zip-bomb/ReDoS guards) with no detection logic of
  its own.
- `scansecret DIR` recursively walks a directory with `.gitignore`-style excludes
  (explicit `--exclude` plus any `.gitignore` files found while walking), default skips
  for VCS/venv/build directories, and symlink-loop-safe handling (`--follow-symlinks`,
  off by default for directories; symlinked files are always read normally).
- Walker-level safety caps independent of the engine's own: `--max-files`,
  `--max-total-size`, `--max-depth`, `--max-time` (overall wall-clock), and
  `--file-timeout` (stop waiting on any single file's analysis past this long, so one
  adversarially-crafted Office/PDF file near the engine's internal decompression cap
  can't hold up the rest of the scan).
- `--json`/`--report` via `scansecret_core.schema` - the one shared cross-tool finding
  schema (`schema_version` "1.0") also used by `sharesift` and `snmp-pentest-tool` -
  plus the same flat `report.json`/`findings.csv`/`report.md`/`findings.jsonl` output
  sharesift produces.
- `--reveal` for unmasked secrets in output (masked by default); output files are
  created `0600` in a `0700` directory.
- `--mode {quick,normal,deep}`, `--scan-binaries`, `--rules`/`--disable-rule`/
  `--enable-rule`/`--categories`/`--no-pii`/`--no-vendor-rules`/`--deep-entropy`,
  `--min-severity`/`--min-confidence`, `--list-rules`/`--check-rules` - the same
  detection-tuning surface sharesift exposes, since it's the same rule engine.
- `--procs` to run the CPU-bound detection step on a process pool for large scans
  (reuses `scansecret_core.worker`'s existing process-pool helper).
- A benchmark corpus (`bench/make_corpus.py`) and scorer (`bench/run_bench.py`)
  specifically covering the new format/metadata coverage (image EXIF/XMP, PDF
  Info-dict/XMP, Office `docProps`, binary strings-carving) with planted secrets,
  decoys, and hostile inputs (corrupt image/PDF, an inflating zip-bomb-style Office
  member, a self-referential symlink).

[Unreleased]: https://github.com/imhasin/scansecret/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/imhasin/scansecret/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/imhasin/scansecret/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/imhasin/scansecret/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/scansecret/releases/tag/v0.1.0
