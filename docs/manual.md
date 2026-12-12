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
- `normal`: all text, config, script, Office (document text, `docProps` and VBA macro source), PDF, image and archive files.
- `deep` (the default): everything in `normal`, plus unknown file types and the free-floating-entropy rule, which is noisy by design.

Binary strings carving is its own flag, `--scan-binaries`, independent of `--mode`, because it means many more and larger file reads. It is on by default; `--no-scan-binaries` turns it off. `--deep-entropy` turns the free-floating-entropy rule on below `--mode deep`.

## All flags

### Scope

| Flag | Default | What it does |
|---|---|---|
| `DIR` (positional) | - | Directory to scan. Omit it only with `--list-rules`/`--check-rules` |
| `--exclude PATTERN` | none (repeatable) | Glob pattern to skip - a bare filename or a path relative to `DIR` - in addition to anything `.gitignore` already excludes |
| `--no-gitignore` | off | Don't honor `.gitignore` files found while walking |
| `--follow-symlinks` | off | Descend into symlinked directories too (loop-safe: each real directory is only ever entered once, so a self-referential symlink can't cause an infinite walk) |
| `--max-depth N` | `100` | Maximum directory depth |
| `--max-files N` | `2000000` | Stop after this many files, writing partial results |
| `--max-total-size SIZE` | unlimited | Stop after reading this many bytes total, e.g. `5G`, `500M` |
| `--max-file-size SIZE` | unset (engine default) | Max bytes read per file. Unset falls back to the engine's own per-type caps: 4 MB for text/config/script, 20 MB for documents/archives, 15 MB for images |
| `--max-time SEC` | `0` (unlimited) | Stop after this many seconds and write partial results |
| `--file-timeout SEC` | `20` | Stop *waiting* on any single file's analysis after this long and move on; `0` = wait as long as it takes. The thread behind it keeps running to completion on its own pool slot and still reports anything it finds - see [How it works](how-it-works.md) |

### Detection

| Flag | Default | What it does |
|---|---|---|
| `--mode {quick,normal,deep}` | `deep` | `deep`: everything - text/config/script/Office/PDF/image/archive, unknown file types and free-floating entropy. `normal`: drop the unknown types and entropy. `quick`: names and high-value files only |
| `--rules FILE\|DIR` | none (repeatable) | Extra/override rule file(s) (YAML); a rule with the same id as a built-in one replaces it |
| `--disable-rule ID_GLOB` | none (repeatable) | Turn rules off, e.g. `gl.*` or `pii.*` |
| `--enable-rule ID` | none (repeatable) | Turn on an optional (off-by-default) rule, e.g. `entropy.free-floating` |
| `--categories LIST` | all | Comma-separated list: only these rule categories (`credential,token,cloud,key,hash,vault,pii,...`) |
| `--no-pii` | off | Skip PII / payment-card rules, including the email/metadata-identity rules |
| `--no-vendor-rules` | off | Skip the imported gitleaks provider-token rules |
| `--deep-entropy` | off | Flag high-entropy strings with no keyword context even below `--mode deep` |
| `--no-deep-entropy` | off | Drop the free-floating high-entropy rule (on by default in `--mode deep`; the noisiest rule) |
| `--scan-binaries` / `--no-scan-binaries` | on | Carve and scan printable strings (ASCII + UTF-16) from `exe`/`dll`/`dmp`/`db` and other binaries; `--no-scan-binaries` skips them for a faster, text-only scan |
| `--min-severity {info,low,medium,high,critical}` | `info` | Lowest severity to report; raise it to filter |
| `--min-confidence 0-1` | `0` | Drop findings below this confidence |

### Output

| Flag | Default | What it does |
|---|---|---|
| `-o`, `--output DIR` | `./scansecret-<timestamp>` | Output directory. Created `0700`; every file in it `0600`, since reports hold harvested secrets |
| `--format FORMAT` | `json,csv,md` | Comma-separated report formats to write: `json` (`report.json`), `csv` (`findings.csv`), `md` (`report.md`) |
| `--json` | off | Also write `<output>/findings.schema.json`: one JSON document in the shared cross-tool finding schema (`schema_version` `1.0`) |
| `--report` | off | Also write `<output>/findings-report.md`: Markdown findings grouped by severity then by rule, in the shared schema |
| `--reveal` | off | Write secrets in clear text in every output (default: partially masked, e.g. `wJ************EY`) |
| `-q`, `--quiet` | off | No live findings printed to stderr while scanning (reports are still written) |
| `--no-color` | off | Disable ANSI colour in the live findings stderr stream |
| `-v`, `--verbose` | `0` (repeatable) | Increase verbosity |

### Performance

| Flag | Default | What it does |
|---|---|---|
| `--threads N` | `8` | Worker threads for file I/O |
| `--procs N` | `-1` | Detection worker processes. `-1`: one per CPU, up to 8 (deep scans are CPU-bound). `0`: run detection in-process instead (skips process-pool startup cost; fine for small/medium scans) |

### Maintenance

| Flag | What it does |
|---|---|
| `--list-rules` | Print every loaded rule (id, severity, category, confidence, name) and exit. No `DIR` needed |
| `--check-rules` | Run every rule's built-in self-tests and exit. No `DIR` needed |
| `--version` | Print the version and exit |

`scansecret --help` is always the authoritative source for defaults if this page and the installed version ever drift.

## Output formats

Every run writes to `<output>/` (default `./scansecret-<timestamp>/`, `0700`, files `0600`):

| File | Written when | Contents |
|---|---|---|
| `findings.jsonl` | always | One JSON object per finding (the engine's native `Finding.to_dict()`), appended as the scan runs - the only file guaranteed complete even if the process is killed mid-scan |
| `report.json` | `--format` includes `json` (default) | `{tool, version, meta, summary: {total, by_severity, by_category}, findings: [...]}` - `meta` carries the run's start/finish time, duration, target, mode, files scanned, bytes read, directories walked, whether `--reveal` was used, and `aborted` (the reason the scan stopped early, or empty) |
| `findings.csv` | `--format` includes `csv` (default) | One row per finding: `severity, score, confidence, rule_id, rule_name, category, path, line, secret, secret_len, paired_user, snippet, source, count, also, notes, hint, size, mtime, id`. Cells that could be interpreted as a spreadsheet formula (start with `=`, `+`, `-`, `@`, tab or CR) are prefixed with `'` |
| `report.md` | `--format` includes `md` (default) | Human-readable Markdown, findings grouped by severity |
| `findings.schema.json` | `--json` | One document in the shared cross-tool finding schema (`schema_version` `1.0`, also used by sharesift and `snmp-pentest-tool`): `{schema_version, tool: "scansecret", tool_version, target, generated_at, findings: [{target, finding_type, severity, evidence, timestamp, description, recommendation, metadata}]}`. `target` is the absolute path (plus `!member` for a file inside an archive/Office container); `finding_type` is the rule id; `evidence` is the masked (or, with `--reveal`, clear) secret or a safe snippet; `metadata` carries `category`, `score`, `confidence`, `source`, `path`, `line`, `count`, `size`, `mtime`, `paired_user`, `tags`, `also`, `notes` |
| `findings-report.md` | `--report` | Markdown findings in the same shared schema, grouped by severity then by rule |

A finding's `score` is `impact * (0.4 + 0.6*confidence)`, from the shared engine (see [How it works](how-it-works.md)).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan completed (including when it stopped early due to `--max-time`, a walk safety cap, or `--file-timeout` on individual files - partial results are still written and `aborted`/the stderr summary say why); or `--check-rules` found no failures |
| `1` | `--check-rules` found at least one failing rule |
| `2` | A rule file failed to load (`--rules`), no `DIR` was given (and neither `--list-rules` nor `--check-rules` was passed), or `DIR` is not a directory |
| `130` | The scan was interrupted with Ctrl-C; reports contain partial results |

## Notable behaviours

- **Read-only.** scansecret never writes, deletes or changes anything under the directory it scans; everything it writes goes to its own output directory.
- **Masked by default.** Every output format masks the secret value unless `--reveal` is passed; treat the output directory as sensitive either way, since it also holds file paths, snippets and rule names.
- **A single adversarial file can't block the scan.** `--file-timeout` (default 20s) stops *waiting* on one file past its budget without killing the thread working on it, so one crafted Office/PDF/image file can't hold up the rest of a large tree. See [How it works](how-it-works.md).
- **Bounded memory regardless of tree size.** Only a small multiple of `--threads` files are ever in flight at once, so a huge directory tree can't queue unbounded pending work in memory.
- **Process pool degrades gracefully.** If the detection process pool crashes mid-scan (`BrokenProcessPool`), the rest of the scan continues in-process rather than aborting.
