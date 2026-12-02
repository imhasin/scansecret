# fs-sharesift

A filesystem secret scanner built on the same detection engine as [sharesift](https://github.com/imhasin/smb-sharesift) (SMB) and `snmp-pentest-tool`: [`sharesift-core`](https://github.com/imhasin/smb-sharesift/tree/main/sharesift-core). Point it at a directory - a mounted share, extracted loot, a webroot, a laptop image, a CI artifact - and it recursively reads every file, extracts text from Office/PDF/zip containers, pulls image EXIF/XMP and PDF/Office metadata, optionally carves printable strings out of binaries, and flags credentials, keys, tokens, hashes and PII with the path, the rule that fired, a masked snippet and a score.

It exists because the obvious alternative - running `exiftool`, `strings` and gitleaks/trufflehog by hand against a tree of files - means three different tools, three different output shapes, and still no coverage of the things none of them do at all: gitleaks/trufflehog/detect-secrets have no idea a PDF's Info dictionary or a JPEG's EXIF `Artist` tag can carry a username or a deploy key, and `exiftool`/`strings` have no scoring, no validators, and no false-positive filtering - just raw output for a human to re-read file by file. fs-sharesift puts the same git-grade secret engine sharesift uses behind a filesystem walker instead of an SMB one, and adds the format-aware extraction (image metadata, PDF metadata, Office document properties, binary strings) so the output is ranked and low-noise rather than a wall of regex hits on every file it touched.

It is read-only - it never writes, deletes or changes anything under the directory it scans - but it does read every file it finds there, so point it at directories you are authorised to read and copy, and treat its own output directory (which holds the secrets it found) as sensitive.

## Benchmark

`bench/make_corpus.py` builds a small, synthetic, labeled corpus (nothing in it is a real credential) focused specifically on the coverage this tool adds beyond plain text: planted secrets in JPEG EXIF/XMP, a PDF Info dict, Office `docProps`, and a binary only recoverable via strings-carving, alongside decoys (placeholder values, stopword-matched metadata, `example.com` addresses) and hostile inputs (a truncated image, a corrupt PDF, a 50MB-inflating zip-bomb-style Office member). `bench/run_bench.py` runs fs-sharesift against it and scores per-file precision/recall against the ground-truth manifest, plus `detect-secrets` on the same corpus for contrast (gitleaks/trufflehog were not available to build in this environment - see "what wasn't benchmarked" below):

```bash
python bench/make_corpus.py /tmp/corpus
python bench/run_bench.py /tmp/corpus
```

On the current 17-file corpus (7 secret / 10 clean):

| Tool | Precision | Recall | TP | FP | FN |
|---|---:|---:|---:|---:|---:|
| fs-sharesift | 1.00 | 1.00 | 7 | 0 | 0 |
| detect-secrets | — (0 flagged) | 0.00 | 0 | 0 | 7 |

`detect-secrets` scoring 0 recall isn't it being bad at its job - it's a pure text/pattern scanner with no image, PDF-metadata, Office-docProps or binary-strings extraction, so every planted secret in this corpus is in a place it never looks. That gap is exactly the coverage this tool adds.

**What this benchmark does and doesn't show**: it's a small, hand-built corpus checking "does the new format/metadata coverage actually fire, and do the existing false-positive guards still hold on it" - not a large-scale precision/recall study. sharesift's own [BENCHMARK.md](https://github.com/imhasin/smb-sharesift/blob/main/BENCHMARK.md) (84-file dev corpus + a 111-file blind hold-out, scored against Snaffler/gitleaks/betterleaks/trufflehog/detect-secrets) is the rigorous version of this exercise for the shared text/content-rule engine that this tool also uses - that work applies here too, since the rule engine is the same package. gitleaks and trufflehog weren't available as prebuilt binaries in the environment this was built in, and building them from source wasn't attempted to avoid an untracked scope increase on the benchmark side; a Go toolchain is present, so adding them to `run_bench.py` later is straightforward if useful. Snaffler (a .NET tool) wasn't attempted for the same reason sharesift's own comparison replays its rules in Python rather than running the real binary.

## Install

```bash
pipx install git+https://github.com/imhasin/fs-sharesift.git   # installs the `fs-sharesift` command
pipx inject fs-sharesift pypdf Pillow                           # optional: PDF text extraction, image EXIF/XMP
```

Python 3.9+. The detection engine (`sharesift-core`) is pulled in automatically from its home in the `smb-sharesift` repo. `pipx upgrade fs-sharesift` always moves to the latest `main` (the version is git-derived via `setuptools-scm`). From a clone: `git clone … && cd fs-sharesift && pipx install .` (or `pip install -e '.[dev]'` for development - also installs `pytest`).

## Manual

```bash
# scan a directory, masked findings to stderr, reports to ./fs-sharesift-<timestamp>/
fs-sharesift /mnt/loot

# extra excludes alongside any .gitignore files found while walking
fs-sharesift . --exclude '*.log' --exclude build/

# machine-readable output + a Markdown write-up, in a named directory
fs-sharesift /data --json --report -o findings

# also carve printable strings from binaries, and sniff unknown file types
fs-sharesift /data --scan-binaries --mode deep

# write secrets in clear text instead of masked (treat the output as sensitive)
fs-sharesift /data --reveal -o loot

# run every rule's self-test and exit
fs-sharesift --check-rules
```

Masked by default (`wJ************EY`); `--reveal` writes secrets in clear. The three scan modes - `quick` (names + high-value files only), `normal` (all text/config/script/Office/PDF/image/archive, the default) and `deep` (also unknown file types and the free-floating-entropy rule, which is noisy by design) - mirror sharesift's. Binary strings-carving is its own flag, `--scan-binaries`, independent of `--mode`, because it means many more and larger file reads.

| Group | Key flags |
|---|---|
| Scope | `DIR` (positional), `--exclude`, `--no-gitignore`, `--follow-symlinks`, `--max-depth`, `--max-files`, `--max-total-size`, `--max-file-size`, `--max-time` |
| Detection | `--mode`, `--rules`, `--disable-rule`, `--enable-rule`, `--categories`, `--no-pii`, `--no-vendor-rules`, `--deep-entropy`, `--scan-binaries`, `--min-severity`, `--min-confidence` |
| Output | `-o/--output`, `--format`, `--json`, `--report`, `--reveal`, `-q/--quiet`, `--no-color`, `-v/--verbose` |
| Performance | `--threads`, `--procs`, `--file-timeout` |
| Maintenance | `--list-rules`, `--check-rules`, `--version` |

`--max-time` bounds overall wall-clock (writes partial results and stops accepting new work past the deadline); `--file-timeout` (default 20s) bounds how long *any single file's* analysis can hold up the rest of the scan - see "methodology" below for why that one exists. Run `fs-sharesift --help` for the full reference with defaults.

## Methodology

**Detection**: 100% reused from `sharesift-core` - rule loading (YAML content/path rules, allowlists), format sniffing (text/UTF-16/Office zip/legacy OLE/PDF/zip archive/image), extraction (now including image EXIF/XMP, PDF Info-dict + XMP, Office `docProps`), scoring (`score = impact * (0.4 + 0.6*confidence)`), and the validator/entropy/context pipeline. This tool adds none of its own detection logic - every finding, every rule ID, every severity comes from the exact same engine sharesift uses, so a rule change there is a rule change here with no copy to keep in sync.

**What this tool adds is the filesystem layer** (`src/fs_sharesift/`):

- `walk.py` - a dependency-free recursive walker: `.gitignore`-style excludes (explicit `--exclude` plus any `.gitignore` files found while walking) via `fnmatch`, default skips for VCS/venv/build directories, and symlink handling that matters for a tool meant to be pointed at arbitrary trees: a symlinked *file* is always just read normally (resolving to wherever it points is ordinary file reading, and finding where a secret-laden symlink points is useful pentest signal); a symlinked *directory* is never descended into by default, and only with `--follow-symlinks` - in which case every directory actually entered (symlinked or not) is tracked by `(st_dev, st_ino)` for the life of the walk, so a cycle of any shape (a direct self-loop, an ancestor loop, or a multi-hop cycle through several symlinks) is entered at most once and then skipped, not followed forever. `--max-files`/`--max-total-size`/`--max-depth` cap the walk itself, independent of anything the engine does per file.
- `scanner.py` - orchestration: for each file the walker yields, builds a `FileCtx` and calls `Engine.classify_path`/`scan_bytes` exactly the way sharesift's `worker.py` does, over a thread pool (I/O-bound reads release the GIL) with an optional process pool (`--procs`, reusing `sharesift_core.worker`'s own process-pool helper) for the CPU-bound detection step on larger scans.
- `report.py` - the flat `report.json`/`findings.csv`/`report.md`/`findings.jsonl` outputs, plus `--json`/`--report` via `sharesift_core.schema` (the one shared cross-tool finding schema, also used by sharesift and `snmp-pentest-tool` - not a fourth hand-rolled copy of the same dict shape).

**Why `--file-timeout` exists**: `sharesift-core`'s Office/zip extraction caps how much a container can inflate (64MB per member, 256MB total) so a zip bomb can't exhaust memory - but decompressing and regex-scanning tens of megabytes is still real CPU work, and Python can't preempt a thread mid-regex. A single adversarially-crafted Office file sized just under that cap can cost the engine's extraction step upwards of 20-30 seconds on its own, which a tool meant to be pointed at arbitrary/untrusted directory trees (a webroot, an upload directory, extracted archives from an engagement) should not let block the rest of the scan. `--file-timeout` (default 20s) stops *waiting* on any one file past that budget and moves on - it doesn't (can't) kill the thread doing the work, which keeps running to completion in the background on its own pool slot and still reports anything it finds, but it stops holding up every other file behind it. `--max-time` is the outer version of the same idea: a wall-clock budget for the whole scan.

## Security review

Reviewed against: command/code injection (no subprocess/shell use anywhere in this tool), path traversal and zip-slip (the walker only ever reads from paths it discovered under the scan root or a followed symlink - it never writes to a path derived from scanned content, so there's no zip-slip-shaped output path to exploit; the zip-slip/zip-bomb protections for *archive contents* live in `sharesift-core` and are unchanged here), unsafe deserialization (no pickle/YAML/XML parsing added - rule YAML loading is `sharesift-core`'s existing `yaml.safe_load`-based loader), ReDoS (no new regexes beyond simple `fnmatch`-translated glob patterns for excludes), resource exhaustion (`--max-files`/`--max-total-size`/`--max-depth`/`--max-time`/`--file-timeout`, plus a bounded in-flight-futures window so a huge tree can't queue unbounded `Future` objects in memory), crash-safety on hostile input (verified via the corrupt-image/corrupt-PDF/zip-bomb/self-referential-symlink/broken-symlink fixtures in `tests/` and `bench/make_corpus.py` - none of them raise or hang the scan), secrets in argv (nothing here puts a secret value on the command line; `--reveal` only affects what gets *written to the output files*, which are created `0600` in a `0700` directory via `report.open_private`/`private_dir`), and no real secrets are committed anywhere in this repo (every value in `bench/make_corpus.py` and `tests/` is generated at run time or is a hardcoded, obviously-synthetic placeholder).
