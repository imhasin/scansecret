# Manual

## Usage

```bash
# scan a directory, masked findings to stderr, reports to ./scansecret-<timestamp>/
scansecret /mnt/loot

# extra excludes alongside any .gitignore files found while walking
scansecret . --exclude '*.log' --exclude build/

# machine-readable output + a Markdown write-up, in a named directory
scansecret /data --json --report -o findings

# a faster, narrower scan: skip binaries, normal mode, medium and above
scansecret /data --no-scan-binaries --mode normal --min-severity medium

# write secrets in clear text instead of masked (treat the output as sensitive)
scansecret /data --reveal -o loot

# run every rule's self-test and exit
scansecret --check-rules
```

## Defaults

A bare `scansecret DIR` is the full-depth scan:

- **Mode** is `deep`.
- **Binary carving** is on.
- **Minimum severity** is `info`, so everything is reported.
- **Processes**: one detection worker process per CPU, up to 8.

Every default can be narrowed with a flag. Narrowing trades coverage for speed or less noise:

| Flag | Effect |
|---|---|
| `--mode normal` | Drop unknown file types and the free-floating-entropy rule. |
| `--mode quick` | Names and high-value files only. |
| `--no-scan-binaries` | Skip string carving from binaries, for a faster text-only scan. |
| `--no-deep-entropy` | Drop the free-floating high-entropy rule, the noisiest one. |
| `--min-severity LEVEL` | Report only findings at or above this severity. |
| `--procs N` | Set the worker process count; `0` runs detection in-process. |

Output is masked by default (`wJ************EY`); `--reveal` writes secrets in clear.

## Scan modes

The three modes mirror sharesift's:

- `quick`: names and high-value files only.
- `normal`: all text, config, script, Office, PDF, image and archive files.
- `deep` (the default): everything in `normal`, plus unknown file types and the free-floating-entropy rule, which is noisy by design.

Binary strings carving is its own flag, `--scan-binaries`, independent of `--mode`, because it means many more and larger file reads. It is on by default; `--no-scan-binaries` turns it off. `--deep-entropy` turns the free-floating-entropy rule on below `--mode deep`.

## Flags

| Group | Key flags |
|---|---|
| Scope | `DIR` (positional), `--exclude`, `--no-gitignore`, `--follow-symlinks`, `--max-depth`, `--max-files`, `--max-total-size`, `--max-file-size`, `--max-time` |
| Detection | `--mode`, `--rules`, `--disable-rule`, `--enable-rule`, `--categories`, `--no-pii`, `--no-vendor-rules`, `--deep-entropy`, `--no-deep-entropy`, `--scan-binaries` / `--no-scan-binaries`, `--min-severity`, `--min-confidence` |
| Output | `-o/--output`, `--format`, `--json`, `--report`, `--reveal`, `-q/--quiet`, `--no-color`, `-v/--verbose` |
| Performance | `--threads`, `--procs`, `--file-timeout` |
| Maintenance | `--list-rules`, `--check-rules`, `--version` |

`--max-time` bounds overall wall-clock: it writes partial results and stops accepting new work past the deadline. `--file-timeout` (default 20s) bounds how long any single file's analysis can hold up the rest of the scan; see [How it works](how-it-works.md) for why it exists. Run `scansecret --help` for the full reference with defaults.
