#!/usr/bin/env python3
"""Score scansecret (and, if installed, detect-secrets) against the corpus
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
import time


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


# Profiles scored. "default" is what a bare `scansecret DIR` does (full depth);
# the others are the documented ways to narrow it.
PROFILES = {
    "default (deep, binaries, info+)": [],
    "--min-severity low": ["--min-severity", "low"],
    "--min-severity medium": ["--min-severity", "medium"],
    "--mode normal --min-severity low": ["--mode", "normal", "--min-severity", "low"],
}


def run_scansecret(corpus_dir: str, outdir: str, extra=()) -> set:
    cmd = [
        sys.executable, "-m", "scansecret.cli", corpus_dir, *extra,
        "--file-timeout", "10", "--json", "-o", outdir, "-q",
    ]
    subprocess.run(cmd, check=True, timeout=300)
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


def _row(name, r, secs):
    f1 = 2 * r["precision"] * r["recall"] / (r["precision"] + r["recall"]) if r["tp"] else 0.0
    fpr = r["fp"] / (r["fp"] + r["tn"]) if (r["fp"] + r["tn"]) else 0.0
    return {"tool": name, "precision": round(r["precision"], 3) if r["tp"] + r["fp"] else None,
            "recall": round(r["recall"], 3), "f1": round(f1, 3), "fpr": round(fpr, 3), "seconds": round(secs, 2),
            "tp": r["tp"], "fp": r["fp"], "fn": r["fn"], "tn": r["tn"],
            "misses": r["misses"], "false_positives": r["false_positives"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus_dir")
    ap.add_argument("--out", help="write results JSON here")
    args = ap.parse_args()
    manifest = _load_manifest(args.corpus_dir)
    rows = []
    for name, extra in PROFILES.items():
        with tempfile.TemporaryDirectory() as outdir:
            t0 = time.perf_counter()
            flagged = run_scansecret(args.corpus_dir, outdir, extra)
            rows.append(_row(f"scansecret {name}", _score(flagged, manifest), time.perf_counter() - t0))
    t0 = time.perf_counter()
    ds_flagged = run_detect_secrets(args.corpus_dir)
    if ds_flagged is not None:
        rows.append(_row("detect-secrets", _score(ds_flagged, manifest), time.perf_counter() - t0))
    print("| Tool / profile | P | R | F1 | FPR | TP | FP | FN | Seconds |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        p = "-" if r["precision"] is None else f"{r['precision']:.2f}"
        print(f"| {r['tool']} | {p} | {r['recall']:.2f} | {r['f1']:.2f} | {r['fpr']:.2f} | {r['tp']} | {r['fp']} | {r['fn']} | {r['seconds']} |")
        for rel, cls in r["false_positives"]:
            print(f"|   FP {rel} ({cls}) |||||||||")
    if ds_flagged is None:
        print("detect-secrets: skipped (not installed or output not parseable)")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"corpus_files": len(manifest), "results": rows}, fh, indent=1)
            fh.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
