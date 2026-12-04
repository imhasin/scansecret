# How it works

## Detection

Detection is entirely reused from `scansecret-core`: rule loading (YAML content and path rules, allowlists), format sniffing (text, UTF-16, Office zip, legacy OLE, PDF, zip archive, image), extraction (including image EXIF/XMP, PDF Info dictionary and XMP, Office `docProps`, and VBA macro source decompressed from `vbaProject.bin` in `.xlsm`/`.docm`/`.pptm` and legacy `.xls`/`.doc`/`.ppt`, reported as `found in vba:<module>`), scoring (`score = impact * (0.4 + 0.6*confidence)`), and the validator, entropy and context pipeline. This tool adds none of its own detection logic. Every finding, rule ID and severity comes from the same engine sharesift uses, so a rule change there is a rule change here with no copy to keep in sync.

## The walker and the CLI

The filesystem walker lives in `scansecret-core` (`scansecret_core.adapters.filesystem.Walker` and `FilesystemAdapter`). sharesift's SMB walker and this tool's filesystem walker are both source adapters feeding the same detector pipeline. See the scansecret-core README for the walker's `.gitignore`-style excludes, symlink-loop safety and size caps.

What this repo (`src/scansecret/`) adds is the thin CLI wrapper:

- `scanner.py`: orchestration. For each file the walker yields, it builds a `FileCtx` and calls `Engine.classify_path` and `scan_bytes` the way sharesift's `worker.py` does, over a thread pool (I/O-bound reads release the GIL) and a process pool for the CPU-bound detection step. The process pool is on by default, one process per CPU up to 8, and `--procs` changes it. It reuses `scansecret_core.worker`'s process-pool helper.
- `report.py`: the flat `report.json`, `findings.csv`, `report.md` and `findings.jsonl` outputs, plus `--json` and `--report` via `scansecret_core.schema`, the one shared cross-tool finding schema also used by sharesift and `snmp-pentest-tool`.
- `cli.py` and `selftest.py`: argument parsing, `--check-rules` and `--list-rules`, and output formatting.

## Why `--file-timeout` exists

`scansecret-core`'s Office and zip extraction caps how much a container can inflate (64MB per member, 256MB total) so a zip bomb cannot exhaust memory. Decompressing and regex-scanning tens of megabytes is still real CPU work, and Python cannot preempt a thread mid-regex. A single adversarial Office file sized just under that cap can cost the extraction step upwards of 20-30 seconds on its own. A tool meant to be pointed at untrusted trees (a webroot, an upload directory, extracted archives from an engagement) should not let that block the rest of the scan.

`--file-timeout` (default 20s) stops waiting on any one file past that budget and moves on. It does not, and cannot, kill the thread doing the work: that thread keeps running to completion on its own pool slot and still reports anything it finds, but it no longer holds up every other file behind it. `--max-time` is the outer version of the same idea: a wall-clock budget for the whole scan.
