# scansecret

A filesystem secret scanner built on the same detection engine as [sharesift](https://github.com/imhasin/smb-sharesift) (SMB) and `snmp-pentest-tool`: [`scansecret-core`](https://github.com/imhasin/scansecret-core), its own standalone package. Point it at a directory (a mounted share, extracted loot, a webroot, a laptop image, a CI artifact) and it recursively reads every file, extracts text from Office/PDF/zip containers, pulls image EXIF/XMP and PDF/Office metadata, carves printable strings out of binaries, and flags credentials, keys, tokens, hashes and PII with the path, the rule that fired, a masked snippet and a score.

It is read-only. It never writes, deletes or changes anything under the directory it scans. It does read every file it finds there, so point it at directories you are authorised to read and copy, and treat its own output directory (which holds the secrets it found) as sensitive.

```bash
pipx install git+https://github.com/imhasin/scansecret.git
scansecret /mnt/loot
```

Python 3.9+. The detection engine and its PDF/image decoders (`scansecret-core[pdf,image]`) are pulled in automatically. `pipx upgrade scansecret` always moves to the latest `main`, because the version is git-derived via `setuptools-scm`. From a clone: `git clone ... && cd scansecret && pipx install .`, or `pip install -e '.[dev]'` for development, which also installs `pytest`.

## Why it exists

The obvious alternative is running `exiftool`, `strings` and gitleaks/trufflehog by hand against a tree of files. That means three tools, three output shapes, and still no coverage of what none of them do: gitleaks, trufflehog and detect-secrets have no idea a PDF's Info dictionary or a JPEG's EXIF `Artist` tag can carry a username or a deploy key, and `exiftool` and `strings` have no scoring, no validators and no false-positive filtering, just raw output for a human to re-read file by file. scansecret puts the same git-grade secret engine sharesift uses behind a filesystem walker instead of an SMB one, and adds the format-aware extraction (image metadata, PDF metadata, Office document properties, binary strings) so the output is ranked and low-noise rather than a wall of regex hits on every file it touched.

## Where to go next

- [Manual](manual.md): usage, scan modes, narrowing flags, the full flag reference.
- [How it works](how-it-works.md): detection, the walker, the thin CLI, and why `--file-timeout` exists.
- [Benchmark](benchmark.md): the synthetic corpus, what it shows and what it does not.
- [Security review](security.md): what the tool was reviewed against.
- [Development](development.md): tests and running the benchmark.
- [Changelog](https://github.com/imhasin/scansecret/blob/main/CHANGELOG.md)
