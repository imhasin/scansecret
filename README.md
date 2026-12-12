# scansecret

A filesystem secret scanner. Point it at a directory (a mounted share, extracted loot, a webroot, a laptop image, a CI artifact) and it reads every file, extracts text from Office, PDF and zip containers, decompresses VBA macro source out of macro-enabled Office files (`.xlsm`/`.docm`/`.pptm` and legacy `.xls`/`.doc`/`.ppt`), pulls image EXIF/XMP and PDF/Office metadata, carves printable strings out of binaries, and flags credentials, keys, tokens, hashes and PII with the path, the rule that fired, a masked snippet and a score. It uses the same detection engine as [sharesift](https://github.com/imhasin/smb-sharesift), packaged as [`scansecret-core`](https://github.com/imhasin/scansecret-core).

**Docs: https://imhasin.github.io/scansecret/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/scansecret.git
```

Python 3.9+. The detection engine and its PDF and image decoders are pulled in automatically. `pipx upgrade scansecret` moves to the latest `main`.

## Usage

Point it at a directory and it recursively scans every file it can read, printing masked findings as it goes and writing JSON/CSV/Markdown reports to an output directory.

| Flag | What it does |
|---|---|
| `DIR` | Directory to scan (positional) |
| `--mode {quick,normal,deep}` | Scan depth; `deep` (default) covers everything, `normal` drops unknown types and entropy, `quick` is names and high-value files only |
| `--exclude PATTERN` | Skip a glob pattern, on top of `.gitignore` (repeatable) |
| `--no-scan-binaries` | Skip carving strings out of binaries, for a faster text-only scan |
| `--min-severity LEVEL` | Only report findings at or above this severity |
| `-o`, `--output DIR` | Output directory (default `./scansecret-<timestamp>`) |
| `--json` / `--report` | Also write the shared-schema JSON document / a Markdown findings write-up |
| `--reveal` | Write secrets in clear text instead of masked |
| `--check-rules` | Run every rule's self-test and exit |

```bash
# scan a directory, masked findings to stderr, reports written alongside
scansecret /mnt/loot

# extra excludes on top of any .gitignore
scansecret . --exclude '*.log' --exclude build/

# machine-readable + Markdown write-up, in a named output directory
scansecret /data --json --report -o findings

# faster, narrower scan: skip binaries, normal mode, medium severity and up
scansecret /data --no-scan-binaries --mode normal --min-severity medium

# write secrets in clear text (treat the output directory as sensitive)
scansecret /data --reveal -o loot
```

Every flag, default, output file and exit code is in the [manual](https://imhasin.github.io/scansecret/manual/).

## How it works

The walker feeds each file to the shared `scansecret-core` engine, which sniffs the format, extracts text and metadata, runs the rules, and scores each hit with validators, entropy and context checks. A thread pool does the file I/O and a process pool does the CPU-bound detection. The default scan is deep, carves strings from binaries, and reports everything down to info severity; flags narrow it. Findings are written as JSON, CSV and Markdown, masked unless you pass `--reveal`. The scan is read-only.

## Why it exists

Running `exiftool`, `strings` and gitleaks or trufflehog by hand over a tree means three tools with three output shapes. gitleaks, trufflehog and detect-secrets do not look inside a PDF's Info dictionary or a JPEG's EXIF `Artist` tag, where a username or deploy key can sit, and `exiftool` and `strings` have no scoring, validators or false-positive filtering. scansecret puts the sharesift secret engine behind a filesystem walker and adds the format-aware extraction, so the output is ranked and low-noise. On its small synthetic corpus detect-secrets finds none of the planted secrets; see the [benchmark page](https://imhasin.github.io/scansecret/benchmark/) for the full numbers and caveats.

## Documentation

The [docs site](https://imhasin.github.io/scansecret/) has the [manual](https://imhasin.github.io/scansecret/manual/) (usage, flags, narrowing a scan), [how it works](https://imhasin.github.io/scansecret/how-it-works/) (detection, walker, `--file-timeout`), the [benchmark](https://imhasin.github.io/scansecret/benchmark/), the [security review](https://imhasin.github.io/scansecret/security/) and [development](https://imhasin.github.io/scansecret/development/) notes. Sources are in [`docs/`](docs/).

## License

MIT
