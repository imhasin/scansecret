"""Output writers: streaming JSONL, a flat report.json/csv/md, plus the shared
cross-tool finding schema (``--json``/``--report``), via ``scansecret_core.schema``
- the one canonical copy also used by sharesift and snmp-pentest-tool."""

from __future__ import annotations

import csv
import json
import os
import threading
import time
from collections import Counter
from typing import Dict, List

from scansecret_core.detectors.engine import Finding
from scansecret_core.schema import SCHEMA_VERSION  # noqa: F401  (re-exported for convenience)
from scansecret_core import schema as _schema
from scansecret_core.detectors.textutil import term_safe

from . import __version__

SEV_ORDER = ("critical", "high", "medium", "low", "info")

CSV_FIELDS = [
    "severity", "score", "confidence", "rule_id", "rule_name", "category", "path", "line",
    "secret", "secret_len", "paired_user", "snippet", "source", "count", "also", "notes",
    "hint", "size", "mtime", "id",
]


def _fmt_time(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) if t else ""


def private_dir(path: str) -> None:
    """Create the output directory owner-only (0700): reports hold harvested secrets."""
    os.makedirs(path, mode=0o700, exist_ok=True)


def open_private(path: str, mode: str = "w", **kw):
    """open() that creates the file 0600 (and tightens an existing one)."""
    flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if "a" in mode else os.O_TRUNC)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return os.fdopen(fd, mode, **kw)
    except Exception:
        os.close(fd)
        raise


class Sink:
    """Thread-safe collector; appends every finding to ``findings.jsonl`` as it arrives."""

    def __init__(self, outdir: str):
        self.outdir = outdir
        private_dir(outdir)
        self.findings: List[Finding] = []
        self._lock = threading.Lock()
        self._fh = open_private(os.path.join(outdir, "findings.jsonl"), "a", encoding="utf-8")

    def add(self, f: Finding) -> None:
        with self._lock:
            self.findings.append(f)
            self._fh.write(json.dumps(f.to_dict(), ensure_ascii=False) + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            self._fh.close()


def sort_findings(fs: List[Finding]) -> List[Finding]:
    return sorted(fs, key=lambda f: (-f.score, f.path, f.line))


# --------------------------------------------------------------------------
# Shared cross-tool finding schema (schema_version "1.0") - see
# scansecret_core.schema's docstring: this is the one canonical definition,
# shared verbatim with sharesift (SMB) and snmp-pentest-tool.
# --------------------------------------------------------------------------


def shared_finding(f: Finding, root: str, generated_at: str) -> dict:
    """One finding in the shared schema. Reuses the engine's own redaction:
    ``f.secret`` is already masked unless ``--reveal`` was passed."""
    evidence = f.secret or term_safe(f.snippet[:200], keep="\t")
    target = os.path.normpath(os.path.join(root, f.path.replace("/", os.sep)))
    if f.member:
        target += f"!{f.member}"
    return _schema.build_finding(
        target=target,
        finding_type=f.rule_id,
        severity=f.severity,
        evidence=evidence,
        timestamp=generated_at,
        description=f.rule_name,
        recommendation=f.hint,
        metadata={
            "category": f.category,
            "score": f.score,
            "confidence": round(f.confidence, 2),
            "source": f.source,
            "path": f.path,
            "line": f.line,
            "count": f.count,
            "size": f.size,
            "mtime": _fmt_time(f.mtime),
            "paired_user": f.paired_user,
            "tags": list(f.tags),
            "also": list(f.also),
            "notes": list(f.notes),
        },
    )


def shared_schema_doc(fs: List[Finding], root: str, target: str, generated_at: str) -> dict:
    return _schema.schema_doc(
        findings=[shared_finding(f, root, generated_at) for f in fs],
        tool="scansecret", tool_version=__version__, target=target, generated_at=generated_at,
    )


def write_shared_json(outdir: str, doc: dict) -> str:
    return _schema.write_shared_json(outdir, doc)


def write_findings_report(outdir: str, fs: List[Finding], root: str, target: str, generated_at: str) -> str:
    findings = [shared_finding(f, root, generated_at) for f in fs]
    return _schema.write_findings_report(
        outdir, findings, tool="scansecret", target=target, generated_at=generated_at,
        tags=["pentest", "scansecret", "filesystem"],
    )


def _csv_safe(v):
    """Neutralise spreadsheet formula injection in attacker-controlled cells."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def _md_cell(s: str) -> str:
    return term_safe(str(s).replace("|", "\\|").replace("\n", " "))


def write_reports(outdir: str, fs: List[Finding], meta: dict, formats=("json", "csv", "md")) -> Dict[str, str]:
    fs = sort_findings(fs)
    paths: Dict[str, str] = {}
    if "json" in formats:
        p = os.path.join(outdir, "report.json")
        with open_private(p, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "tool": "scansecret", "version": __version__, "meta": meta,
                    "summary": {
                        "total": len(fs),
                        "by_severity": dict(Counter(f.severity for f in fs)),
                        "by_category": dict(Counter(f.category for f in fs)),
                    },
                    "findings": [f.to_dict() for f in fs],
                },
                fh, indent=2, ensure_ascii=False,
            )
        paths["json"] = p
    if "csv" in formats:
        p = os.path.join(outdir, "findings.csv")
        with open_private(p, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
            w.writeheader()
            for f in fs:
                d = f.to_dict()
                d["also"] = ";".join(d.get("also", []))
                d["notes"] = " | ".join(d.get("notes", []))
                d["mtime"] = _fmt_time(f.mtime)
                w.writerow({k: _csv_safe(d.get(k, "")) for k in CSV_FIELDS})
        paths["csv"] = p
    if "md" in formats:
        p = os.path.join(outdir, "report.md")
        with open_private(p, "w", encoding="utf-8") as fh:
            fh.write(_markdown(fs, meta))
        paths["md"] = p
    return paths


def _markdown(fs: List[Finding], meta: dict) -> str:
    c = Counter(f.severity for f in fs)
    o = ["# scansecret report", ""]
    o.append(f"- Run: {meta.get('started','')} -> {meta.get('finished','')}  ({meta.get('duration','')})")
    o.append(f"- Target: `{_md_cell(meta.get('target',''))}`")
    o.append(f"- Scanned: {meta.get('files_scanned',0):,} files, {meta.get('bytes_read',0):,} bytes, {meta.get('dirs',0):,} directories")
    o.append(f"- Findings: **{len(fs)}**  (" + ", ".join(f"{s}: {c.get(s, 0)}" for s in SEV_ORDER) + ")")
    if not meta.get("revealed"):
        o.append("- Secrets are masked in this report. Re-run with `--reveal` to write them in clear (treat the output as sensitive).")
    o.append("")
    o.append("## Findings")
    o.append("")
    for sev in SEV_ORDER:
        items = [f for f in fs if f.severity == sev]
        if not items:
            continue
        o.append(f"### {sev.capitalize()} ({len(items)})")
        o.append("")
        for f in items:
            loc = _md_cell(f.path + (f"!{f.member}" if f.member else ""))
            o.append(f"**{f.rule_name}** (`{f.rule_id}`, score {f.score}, confidence {int(f.confidence * 100)}%)  ")
            o.append(f"File: `{loc}`" + (f" line {f.line}" if f.line else "") + "  ")
            bits = []
            if f.secret:
                bits.append(f"secret `{_md_cell(f.secret)}` (len {f.secret_len})")
            if f.paired_user:
                bits.append(f"user `{_md_cell(f.paired_user)}`")
            if f.count > 1:
                bits.append(f"{f.count} matches in file")
            if bits:
                o.append(" · ".join(bits) + "  ")
            if f.snippet:
                o.append("```")
                o.append(term_safe(f.snippet, keep="\t").replace("```", "`\u200b``"))
                o.append("```")
            for n in f.notes:
                o.append(f"- {term_safe(n)}")
            if f.hint:
                o.append(f"- Fix: {f.hint}")
            o.append("")
    return "\n".join(o)
