# Changelog

All notable changes to fs-sharesift are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags (see the README).

## [Unreleased]

### Added
- Initial release: a standalone filesystem secret scanner built on `sharesift-core`
  (the detection engine factored out of `imhasin/smb-sharesift`), reusing every one of
  its capabilities (text/config/script/Office/PDF/zip-archive scanning, image EXIF/XMP
  and PDF/Office metadata extraction, binary strings-carving, the validator/entropy/
  context scoring pipeline, zip-slip/zip-bomb/ReDoS guards) with no detection logic of
  its own.
- `fs-sharesift DIR` recursively walks a directory with `.gitignore`-style excludes
  (explicit `--exclude` plus any `.gitignore` files found while walking), default skips
  for VCS/venv/build directories, and symlink-loop-safe handling (`--follow-symlinks`,
  off by default for directories; symlinked files are always read normally).
- Walker-level safety caps independent of the engine's own: `--max-files`,
  `--max-total-size`, `--max-depth`, `--max-time` (overall wall-clock), and
  `--file-timeout` (stop waiting on any single file's analysis past this long, so one
  adversarially-crafted Office/PDF file near the engine's internal decompression cap
  can't hold up the rest of the scan).
- `--json`/`--report` via `sharesift_core.schema` - the one shared cross-tool finding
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
  (reuses `sharesift_core.worker`'s existing process-pool helper).
- A benchmark corpus (`bench/make_corpus.py`) and scorer (`bench/run_bench.py`)
  specifically covering the new format/metadata coverage (image EXIF/XMP, PDF
  Info-dict/XMP, Office `docProps`, binary strings-carving) with planted secrets,
  decoys, and hostile inputs (corrupt image/PDF, an inflating zip-bomb-style Office
  member, a self-referential symlink).
