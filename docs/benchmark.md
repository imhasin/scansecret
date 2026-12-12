# Benchmark

`bench/make_corpus.py` builds a small, synthetic, labeled corpus. Nothing in it is a real credential. It focuses on the coverage this tool adds beyond plain text: planted secrets in JPEG EXIF/XMP, a PDF Info dictionary, Office `docProps`, and a binary only recoverable by strings carving. Alongside those are decoys (placeholder values, stopword-matched metadata, `example.com` addresses) and hostile inputs (a truncated image, a corrupt PDF, a 50MB-inflating zip-bomb-style Office member).

`bench/run_bench.py` runs scansecret against it with the default profile and each documented narrowing flag, scores per-file precision and recall against the ground-truth manifest, and runs `detect-secrets` on the same corpus for contrast. `make benchmark` does both steps.

The corpus has 17 files, 7 with a secret and 10 clean. The current numbers, with the default profile and each narrowing flag, are in the [benchmark methodology](https://github.com/imhasin/scansecret/blob/main/bench/METHODOLOGY.md) and the raw output is [`bench/results.json`](https://github.com/imhasin/scansecret/blob/main/bench/results.json). The scripts are [`make_corpus.py`](https://github.com/imhasin/scansecret/blob/main/bench/make_corpus.py) and [`run_bench.py`](https://github.com/imhasin/scansecret/blob/main/bench/run_bench.py).

`detect-secrets` scores 0 recall here. That is not it being bad at its job: it is a pure text and pattern scanner with no image, PDF-metadata, Office-docProps or binary-strings extraction, so every planted secret in this corpus is in a place it never looks. That gap is the coverage this tool adds.

## What this benchmark does and does not show

It is a small, hand-built corpus checking whether the format and metadata coverage fires and whether the existing false-positive guards hold on it. It is not a large-scale precision and recall study. sharesift's own [BENCHMARK.md](https://github.com/imhasin/smb-sharesift/blob/main/BENCHMARK.md) (an 84-file dev corpus and a 111-file blind hold-out, scored against Snaffler, gitleaks, betterleaks, trufflehog and detect-secrets) is the rigorous version for the shared text and content-rule engine, and it applies here because the rule engine is the same package.

gitleaks and trufflehog were not available as prebuilt binaries where this was built, and building them from source was not attempted to avoid an untracked scope increase. A Go toolchain is present, so adding them to `run_bench.py` later is straightforward. Snaffler (a .NET tool) was not attempted for the same reason sharesift's own comparison replays its rules in Python rather than running the real binary.
