"""Full depth is the default; every flag only narrows. These pin the
defaults so a future edit can't quietly turn a capability off."""

import json

from scansecret.cli import build_parser, main


def test_parser_defaults_are_full_depth():
    a = build_parser().parse_args(["/tmp"])
    assert a.mode == "deep"
    assert a.scan_binaries is True
    assert a.min_severity == "info"
    assert a.min_confidence == 0.0
    assert a.no_deep_entropy is False
    assert a.procs == -1


def test_flags_narrow():
    a = build_parser().parse_args(["/tmp", "--mode", "normal", "--no-scan-binaries", "--no-deep-entropy", "--min-severity", "high", "--procs", "0"])
    assert (a.mode, a.scan_binaries, a.no_deep_entropy, a.min_severity, a.procs) == ("normal", False, True, "high", 0)


def _scan(tmp_path, *flags):
    out = tmp_path / ("out" + "".join(f.strip("-") for f in flags))
    assert main([str(tmp_path / "src"), "--json", "-o", str(out), "-q", "--reveal", *flags]) == 0
    return json.loads((out / "findings.schema.json").read_text())["findings"]


def _tree(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    # unknown extension: only sniffed+scanned in deep mode
    (src / "notes.weirdext").write_text("db_password = Unknown-Ext-Pa55!\n")
    # free-floating entropy, no keyword: only the deep entropy rule sees it
    (src / "blob.txt").write_text("x9Fq2LmZ7wRtKp4NvB8cYd3HsJ6aGe1U\n")
    # binary: only carved with scan-binaries
    (src / "app.dll").write_bytes(b"MZ" + b"\0" * 100 + b"svc_password=Binary-Pa55-2026!\0" + b"\0" * 50)
    # info-level identity (email): dropped by --min-severity low
    (src / "contacts.txt").write_text("owner: ops-lead@corp.example\n")


def test_default_scan_sees_everything_and_flags_filter(tmp_path):
    _tree(tmp_path)
    full = {f.get("evidence") or "" for f in _scan(tmp_path)}
    assert "Unknown-Ext-Pa55!" in full
    assert "Binary-Pa55-2026!" in full
    assert any("ops-lead@corp.example" in s for s in full)

    narrow = {f.get("evidence") or "" for f in _scan(tmp_path, "--mode", "normal", "--no-scan-binaries", "--min-severity", "low")}
    assert "Binary-Pa55-2026!" not in narrow
    assert not any("ops-lead@corp.example" in s for s in narrow)
