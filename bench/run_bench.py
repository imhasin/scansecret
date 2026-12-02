#!/usr/bin/env python3
"""Score fs-sharesift (and, if installed, detect-secrets) against the corpus
built by ``make_corpus.py``: per-file precision/recall against the ground-truth
manifest ("did this file get flagged at all", not "was the exact right rule
fired" - the manifest doesn't encode which rule should fire, just secret/clean).

    python bench/make_corpus.py /tmp/corpus
    python bench/run_bench.py /tmp/corpus
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile


def _load_manifest(corpus_dir: str) -> dict:
    with open(corpus_dir.rstrip("/\\") + ".manifest.json", encoding="utf-8") as fh:
        return json.load(fh)


def _score(flagged: set, manifest: dict) -> dict:
    tp = fp = fn = tn = 0
    misses, false_positives = [], []
    for rel, info in manifest.items():
        is_secret = info["label"] == "secret"
        is_flagged = rel in flagged
        if is_secret and is_flagged:
            tp += 1
        elif is_secret and not is_flagged:
            fn += 1
            misses.append((rel, info["cls"]))
        elif not is_secret and is_flagged:
            fp += 1
            false_positives.append((rel, info["cls"]))
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall,
        "misses": misses, "false_positives": false_positives,
    }


def run_fs_sharesift(corpus_dir: str, outdir: str) -> set:
    cmd = [
        sys.executable, "-m", "fs_sharesift.cli", corpus_dir,
        # --scan-binaries (not --mode deep): binary strings-carving is gated by
        # --scan-binaries alone, independent of --mode. --mode deep additionally
        # turns on the separate, explicitly-documented-as-noisy
        # entropy.free-floating rule, which fires on byte patterns shared by
        # every image this corpus generates with the same encoder/settings
        # (e.g. JFIF/quantization-table bytes) - that is a known, deliberate
        # trade-off of an opt-in rule, not something this benchmark should
        # either hide or get credit/blame for either way.
        "--scan-binaries", "--file-timeout", "10",
        "--json", "-o", outdir, "-q",
    ]
    subprocess.run(cmd, check=True, timeout=120)
    with open(os.path.join(outdir, "findings.schema.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    flagged = set()
    root = os.path.abspath(corpus_dir)
    for f in doc["findings"]:
        target = f["target"].split("!")[0]
        rel = os.path.relpath(target, root).replace(os.sep, "/")
        flagged.add(rel)
    return flagged


def run_detect_secrets(corpus_dir: str) -> set:
    if shutil.which("detect-secrets") is None:
        return None  # noqa: used as a sentinel; caller prints "skipped"
    out = subprocess.run(
        ["detect-secrets", "scan", corpus_dir], capture_output=True, text=True, timeout=120,
    )
    try:
        doc = json.loads(out.stdout)
    except json.JSONDecodeError:
        return None
    root = os.path.abspath(corpus_dir)
    flagged = set()
    for rel in doc.get("results", {}):
        abspath = rel if os.path.isabs(rel) else os.path.join(os.getcwd(), rel)
        flagged.add(os.path.relpath(abspath, root).replace(os.sep, "/"))
    return flagged


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus_dir")
    args = ap.parse_args()
    manifest = _load_manifest(args.corpus_dir)

    with tempfile.TemporaryDirectory() as outdir:
        flagged = run_fs_sharesift(args.corpus_dir, outdir)
    r = _score(flagged, manifest)
    print(f"fs-sharesift: precision={r['precision']:.2f} recall={r['recall']:.2f}  "
          f"tp={r['tp']} fp={r['fp']} fn={r['fn']} tn={r['tn']}")
    for rel, cls in r["misses"]:
        print(f"  MISS  {rel}  ({cls})")
    for rel, cls in r["false_positives"]:
        print(f"  FP    {rel}  ({cls})")

    ds_flagged = run_detect_secrets(args.corpus_dir)
    if ds_flagged is None:
        print("detect-secrets: skipped (not installed or output not parseable)")
    else:
        r2 = _score(ds_flagged, manifest)
        print(f"detect-secrets: precision={r2['precision']:.2f} recall={r2['recall']:.2f}  "
              f"tp={r2['tp']} fp={r2['fp']} fn={r2['fn']} tn={r2['tn']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
