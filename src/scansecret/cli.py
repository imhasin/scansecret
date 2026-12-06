"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections import Counter
from typing import List, Optional

from scansecret_core.detectors.engine import Engine, EngineOptions, Finding
from scansecret_core.detectors.rules import RuleError, load_ruleset
from scansecret_core.detectors.textutil import term_safe

from . import __version__
from .report import Sink, shared_schema_doc, sort_findings, write_findings_report, write_reports, write_shared_json
from .scanner import ScanOptions, Scanner, SEV_ORDER
from .selftest import run_selftests

EPILOG = """\
examples:
  scansecret /mnt/loot                                  # scan a directory, masked output to stdout
  scansecret . --exclude '*.log' --exclude build/        # extra excludes alongside any .gitignore
  scansecret /data --json --report -o findings           # machine-readable + a Markdown write-up
  scansecret /data --no-scan-binaries --mode normal      # faster, text-only scan (deep + binaries is the default)
  scansecret /data --reveal -o loot                      # write secrets in clear (treat the output as sensitive)
  scansecret --check-rules                               # run every rule's built-in tests
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="scansecret",
        description="Recursively scan a filesystem for exposed secrets and sensitive data "
        "(credentials, tokens, keys, PII) using the scansecret-core detection engine: "
        "text/config/script/Office/PDF/archive content, image EXIF/XMP and PDF/Office "
        "metadata, and optional binary strings carving.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", metavar="DIR", help="directory to scan")

    s = p.add_argument_group("scope")
    s.add_argument("--exclude", action="append", default=[], metavar="PATTERN", help="glob pattern to skip (filename, or a path relative to DIR); repeatable")
    s.add_argument("--no-gitignore", action="store_true", help="don't honor .gitignore files found while walking")
    s.add_argument("--follow-symlinks", action="store_true", help="descend into symlinked directories too (loop-safe: each directory is only ever entered once)")
    s.add_argument("--max-depth", type=int, default=100, metavar="N", help="maximum directory depth [100]")
    s.add_argument("--max-files", type=int, default=2_000_000, metavar="N", help="stop after this many files, writing partial results [2000000]")
    s.add_argument("--max-total-size", metavar="SIZE", default="", help="stop after reading this many bytes total, e.g. 5G, 500M (default: unlimited)")
    s.add_argument("--max-file-size", metavar="SIZE", default="", help="max bytes read per file (default: 4M text, 20M documents/archives, 15M images - see docs)")
    s.add_argument("--max-time", type=int, default=0, metavar="SEC", help="stop after this many seconds and write partial results")
    s.add_argument("--file-timeout", type=float, default=20.0, metavar="SEC", help="stop waiting on any single file's analysis after this long and move on (a crafted Office/PDF/image file can cost real CPU time inside the engine's own decompression caps); 0 = wait as long as it takes [20]")

    r = p.add_argument_group("detection")
    r.add_argument("--mode", choices=["quick", "normal", "deep"], default="deep", help="deep (default): everything - text/config/script/Office/PDF/image/archive, unknown file types and free-floating entropy; normal: drop the unknown types and entropy; quick: names + high-value files only [deep]")
    r.add_argument("--rules", action="append", default=[], metavar="FILE|DIR", help="extra/override rule file(s) (YAML); same id replaces a built-in rule")
    r.add_argument("--disable-rule", action="append", default=[], metavar="ID_GLOB", help="turn rules off, e.g. 'gl.*' or 'pii.*'")
    r.add_argument("--enable-rule", action="append", default=[], metavar="ID", help="turn on an optional rule (e.g. entropy.free-floating)")
    r.add_argument("--categories", metavar="LIST", help="only these rule categories (credential,token,cloud,key,hash,vault,pii,...)")
    r.add_argument("--no-pii", action="store_true", help="skip PII / payment-card rules (incl. the email/metadata-identity rules)")
    r.add_argument("--no-vendor-rules", action="store_true", help="skip the imported gitleaks provider-token rules")
    r.add_argument("--deep-entropy", action="store_true", help="flag high-entropy strings with no keyword context even below --mode deep")
    r.add_argument("--no-deep-entropy", action="store_true", help="drop the free-floating high-entropy rule (on by default in --mode deep; the noisiest rule)")
    r.add_argument("--scan-binaries", action=argparse.BooleanOptionalAction, default=True, help="carve and scan printable strings (ASCII + UTF-16) from exe/dll/dmp/db and other binaries; --no-scan-binaries skips them for a faster, text-only scan [on]")
    r.add_argument("--min-severity", choices=SEV_ORDER[::-1], default="info", help="lowest severity to report; raise it to filter [info: report everything]")
    r.add_argument("--min-confidence", type=float, default=0.0, metavar="0-1", help="drop findings below this confidence [0]")

    o = p.add_argument_group("output")
    o.add_argument("-o", "--output", metavar="DIR", help="output directory [./scansecret-<timestamp>]")
    o.add_argument("--format", default="json,csv,md", help="report formats: json,csv,md [all]")
    o.add_argument("--json", action="store_true", help="also write <output>/findings.schema.json: one JSON document in the shared cross-tool finding schema (schema_version 1.0)")
    o.add_argument("--report", action="store_true", help="also write <output>/findings-report.md: Markdown findings grouped by severity then by rule")
    o.add_argument("--reveal", action="store_true", help="write secrets in clear text (default: partially masked)")
    o.add_argument("-q", "--quiet", action="store_true", help="no live findings on stdout (reports are still written)")
    o.add_argument("--no-color", action="store_true")
    o.add_argument("-v", "--verbose", action="count", default=0)

    t = p.add_argument_group("performance")
    t.add_argument("--threads", type=int, default=8, help="worker threads for file I/O [8]")
    t.add_argument("--procs", type=int, default=-1, metavar="N", help="detection worker processes; -1 = one per CPU up to 8 (default: deep scans are CPU-bound), 0 = in-process [-1]")

    m = p.add_argument_group("maintenance")
    m.add_argument("--list-rules", action="store_true", help="print the loaded rules and exit")
    m.add_argument("--check-rules", action="store_true", help="run every rule's built-in self-tests and exit")
    m.add_argument("--version", action="version", version=f"scansecret {__version__}")
    return p


def _parse_size(s: str) -> int:
    if not s:
        return 0
    mult = {"k": 1024, "m": 1024**2, "g": 1024**3}
    s = s.strip().lower().rstrip("b")
    return int(float(s[:-1]) * mult[s[-1]]) if s and s[-1] in mult else int(s)


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


def _fmt_dur(s: float) -> str:
    s = int(s)
    h, rem = divmod(s, 3600)
    m, s = divmod(rem, 60)
    return f"{h}h{m}m{s}s" if h else (f"{m}m{s}s" if m else f"{s}s")


_SEV_COLOR = {
    "critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
    "low": "\033[36m", "info": "\033[2m",
}
_RESET = "\033[0m"


def _print_finding(f: Finding, color: bool) -> None:
    sev = f.severity.upper()
    tag = f"{_SEV_COLOR[f.severity]}[{sev}]{_RESET}" if color else f"[{sev}]"
    # path/member come from the scanned tree (file and archive-member names): never send raw
    # control characters to the operator's terminal
    line = f"{tag} {term_safe(f.path)}" + (f"!{term_safe(f.member)}" if f.member else "") + (f":{f.line}" if f.line else "")
    line += f"  {term_safe(f.rule_name)} (score {f.score})"
    if f.secret:
        line += f"  secret={term_safe(f.secret)}"
    print(line, file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    load_kwargs = dict(
        extra=list(args.rules),
        disable=list(args.disable_rule),
        only_categories=[c.strip() for c in args.categories.split(",")] if args.categories else None,
        builtin_vendor=not args.no_vendor_rules,
        builtin_pii=not args.no_pii,
        enable=list(args.enable_rule) + (["entropy.free-floating"] if ((args.deep_entropy or args.mode == "deep") and not args.no_deep_entropy) else []),
    )
    try:
        rules = load_ruleset(**load_kwargs)
    except RuleError as e:
        print(f"rule error: {e}", file=sys.stderr)
        return 2

    if args.list_rules:
        print(f"{'ID':<46} {'SEV':<9} {'CAT':<12} {'CONF':<5} NAME")
        for r in sorted(rules.content, key=lambda r: (r.category, r.id)):
            print(f"{r.id:<46} {r.severity:<9} {r.category:<12} {int(r.confidence * 100):<5} {r.name}")
        for r in sorted(rules.paths, key=lambda r: r.id):
            print(f"{r.id:<46} {r.severity:<9} {r.category:<12} {int(r.confidence * 100):<5} {r.name} [{r.action}]")
        print(f"\n{len(rules.content)} content rules, {len(rules.paths)} filename/path rules", file=sys.stderr)
        return 0
    if args.check_rules:
        n, fails = run_selftests(rules)
        for f in fails:
            print("FAIL", f)
        print(f"{n} rule checks, {len(fails)} failed")
        return 1 if fails else 0

    if not args.target:
        print("a DIR to scan is required (see --help), or use --list-rules/--check-rules", file=sys.stderr)
        return 2
    if not os.path.isdir(args.target):
        print(f"{args.target}: not a directory", file=sys.stderr)
        return 2

    fmts = tuple(x.strip() for x in args.format.split(",") if x.strip())
    outdir = args.output or time.strftime("scansecret-%Y%m%d-%H%M%S")
    sink = Sink(outdir)
    eopts = EngineOptions(mode=args.mode, reveal=args.reveal, max_size=_parse_size(args.max_file_size), scan_binaries=args.scan_binaries, pii=not args.no_pii)
    engine = Engine(rules, eopts)
    procs = min(os.cpu_count() or 1, 8) if args.procs < 0 else args.procs

    opts = ScanOptions(
        threads=args.threads, procs=procs, exclude=args.exclude, use_gitignore=not args.no_gitignore,
        follow_symlinks=args.follow_symlinks, max_depth=args.max_depth, max_files=args.max_files,
        max_total_bytes=_parse_size(args.max_total_size), min_severity=args.min_severity, min_confidence=args.min_confidence,
        max_time=args.max_time, file_timeout=args.file_timeout,
    )
    root = os.path.abspath(args.target)
    on_finding = None if args.quiet else (lambda f: _print_finding(f, not args.no_color))

    if not args.quiet:
        print(
            f"scansecret {__version__} | target {root} | mode {args.mode} | "
            f"{len(rules.content)} content + {len(rules.paths)} path rules | output {outdir}/",
            file=sys.stderr,
        )
    started = time.time()
    scanner = Scanner(root, engine, sink, opts, on_finding=on_finding, engine_spec={"load": load_kwargs, "opts": eopts})
    try:
        scanner.run()
    except KeyboardInterrupt:
        pass
    sink.close()
    finished = time.time()

    meta = {
        "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(started)),
        "finished": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(finished)),
        "duration": _fmt_dur(finished - started),
        "target": root,
        "mode": args.mode,
        "files_scanned": scanner.stats.files_done,
        "bytes_read": scanner.stats.bytes_read,
        "dirs": scanner.walk_stats.dirs_visited,
        "revealed": args.reveal,
        "aborted": scanner.abort_reason,
    }
    paths = write_reports(outdir, sink.findings, meta, fmts)
    if args.json or args.report:
        generated_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(finished))
        fs_sorted = sort_findings(sink.findings)
        if args.json:
            paths["schema-json"] = write_shared_json(outdir, shared_schema_doc(fs_sorted, root, root, generated_at))
        if args.report:
            paths["findings-report"] = write_findings_report(outdir, fs_sorted, root, root, generated_at)

    cnt = Counter(f.severity for f in sink.findings)
    print(file=sys.stderr)
    if scanner.abort_reason:
        print(f"[!] {scanner.abort_reason}", file=sys.stderr)
    print(
        f"done in {_fmt_dur(finished - started)}: {scanner.stats.files_done:,} files read ({_fmt_bytes(scanner.stats.bytes_read)}), "
        f"{scanner.walk_stats.dirs_visited:,} dirs, {scanner.stats.denied} access-denied, {scanner.stats.errors} errors"
        + (f", {scanner.stats.timed_out} timed out (--file-timeout)" if scanner.stats.timed_out else ""),
        file=sys.stderr,
    )
    print("findings: " + ", ".join(f"{s} {cnt.get(s, 0)}" for s in SEV_ORDER) + f"  (total {len(sink.findings)})", file=sys.stderr)
    for k, v in paths.items():
        print(f"  {k:<7} {v}", file=sys.stderr)
    print(f"  stream  {os.path.join(outdir, 'findings.jsonl')}", file=sys.stderr)
    return 130 if scanner.abort_reason.startswith("interrupted") else 0


def run() -> None:
    """Console-script entry point. A scan that hit ``--file-timeout`` leaves one
    or more background threads still running their one over-budget file (Python
    cannot preempt a thread mid-regex/decompression) - ``main()`` has already
    written every report by the time it returns, but a plain process exit would
    still sit there until those threads finish, because CPython's interpreter
    teardown joins every thread a ThreadPoolExecutor ever created. Flushing then
    hard-exiting skips that join so the CLI returns control to the shell as soon
    as the reports are actually written, without losing any buffered output."""
    rc = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(rc)


if __name__ == "__main__":
    raise SystemExit(main())
