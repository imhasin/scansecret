# scansecret benchmark: methodology

`make benchmark` builds the synthetic corpus (`bench/make_corpus.py`, seeded,
nothing real) and runs `bench/run_bench.py`. That scores per-file precision,
recall, F1 and FPR against the manifest, plus wall time, for the default
profile and each documented narrowing flag, and runs detect-secrets as a
baseline. The output is `bench/results.json`.

## Corpus

17 files: 7 with a planted secret, 10 clean. It targets what scansecret adds
over text scanners:
- secrets in JPEG EXIF/XMP, PDF Info dicts, Office docProps, and a binary that
  only strings-carving can reach
- decoys: placeholder values, stopword metadata, example.com addresses
- hostile files: a truncated PNG, a corrupt PDF, and a 48 KB docx that
  inflates to 50 MB

## Results (scansecret-core 5e3f623, Python 3.13, 4 vCPU)

| Profile | P | R | F1 | FPR | Seconds |
|---|---:|---:|---:|---:|---:|
| default (deep, binaries, everything reported) | 0.88 | 1.00 | 0.93 | 0.10 | 4.4 |
| `--min-severity low` | 1.00 | 1.00 | 1.00 | 0.00 | 4.5 |
| `--min-severity medium` | 1.00 | 0.86 | 0.92 | 0.00 | 4.9 |
| `--mode normal --min-severity low` | 1.00 | 1.00 | 1.00 | 0.00 | 4.4 |
| detect-secrets 1.5 | - | 0.00 | 0.00 | 0.00 | 0.2 |

- The default's one false positive is an INFO-level `pii.metadata-identity`:
  the clean brochure PDF's Author field (`Marketing`). Reporting every author
  field is the point of the default; `--min-severity low` drops it.
- Before scansecret-core 5e3f623, the default profile flagged every JPEG
  (P 0.70). Carved strings include the standard Huffman table
  `CDEFGHIJSTUVWXYZcdefghijstuvwxyz`, which the entropy rule took for a token.
  The 50 MB docx also took 34 s, past the 10 s per-file timeout. Both were
  fixed in the engine.
- detect-secrets scores 0 because every planted secret sits in metadata or a
  binary, where a text scanner never looks.

## Not measured

- Large-scale text precision. That is the shared engine's job, measured on
  smb-sharesift's 84/149 dev and 41/70 hold-out corpora in scansecret-core's
  `bench/METHODOLOGY.md` and smb-sharesift's BENCHMARK.md, with gitleaks,
  trufflehog, betterleaks and Snaffler as baselines.
- gitleaks and trufflehog are not run here. They are Go binaries that are not
  installable from PyPI in CI; on this corpus they would score like
  detect-secrets for the same reason.

## Runtime of the default

On a 9 MB synthetic tree of logs, code and config, a bare `scansecret DIR`
(deep, carving, one worker process per CPU) took 2.0 s. The old default
(normal, in-process) took 24 s: the worker processes more than pay for the
extra depth.
