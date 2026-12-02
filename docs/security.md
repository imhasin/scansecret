# Security review

Reviewed against:

- **Command and code injection.** No subprocess or shell use anywhere in this tool.
- **Path traversal and zip-slip.** The walker, now in `scansecret-core`, only reads from paths it discovered under the scan root or a followed symlink. It never writes to a path derived from scanned content, so there is no zip-slip-shaped output path. The zip-slip and zip-bomb protections for archive contents live in `scansecret-core` and are unchanged here.
- **Unsafe deserialization.** No pickle, YAML or XML parsing added. Rule YAML loading is `scansecret-core`'s existing `yaml.safe_load`-based loader.
- **ReDoS.** No new regexes beyond simple `fnmatch`-translated glob patterns for excludes.
- **Resource exhaustion.** `--max-files`, `--max-total-size`, `--max-depth`, `--max-time` and `--file-timeout`, plus a bounded in-flight-futures window so a huge tree cannot queue unbounded `Future` objects in memory.
- **Crash-safety on hostile input.** Verified with the corrupt-image, corrupt-PDF, zip-bomb, self-referential-symlink and broken-symlink fixtures in `tests/` and `bench/make_corpus.py`. None of them raise or hang the scan.
- **Secrets in argv.** Nothing puts a secret value on the command line. `--reveal` only affects what is written to the output files, which are created `0600` in a `0700` directory via `report.open_private` and `private_dir`.
- **Committed secrets.** No real secrets are committed anywhere in this repo. Every value in `bench/make_corpus.py` and `tests/` is generated at run time or is a hardcoded, obviously synthetic placeholder.
