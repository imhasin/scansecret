from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from scansecret.cli import main


def test_help_exits_zero(capsys):
    # argparse's --help/--version actions print and call sys.exit(0) themselves
    # (SystemExit), rather than letting main() return a value.
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "scansecret" in capsys.readouterr().out


def test_version_exits_zero(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0


def test_list_rules_exits_zero(capsys):
    rc = main(["--list-rules"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ID" in out and "SEV" in out


def test_check_rules_passes(capsys):
    rc = main(["--check-rules"])
    assert rc == 0


def test_no_target_is_an_error(capsys):
    rc = main([])
    assert rc == 2


def test_nonexistent_target_is_an_error(capsys, tmp_path):
    rc = main([str(tmp_path / "does-not-exist")])
    assert rc == 2


def test_empty_directory_does_not_crash(tmp_path, capsys):
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "-o", str(outdir), "-q"])
    assert rc == 0
    assert (outdir / "report.json").exists()
    doc = json.loads((outdir / "report.json").read_text())
    assert doc["summary"]["total"] == 0


def test_end_to_end_json_and_report(tmp_path, capsys):
    (tmp_path / "config.env").write_text(
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "DB_PASSWORD=Sup3rS3cret-2024!\n"
    )
    (tmp_path / "clean.env").write_text("ADMIN_EMAIL=admin@example.com\n")
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "--report", "-o", str(outdir), "-q"])
    assert rc == 0

    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert schema["schema_version"] == "1.0"
    assert schema["tool"] == "scansecret"
    assert any(f["finding_type"] == "cloud.aws-secret-access-key" for f in schema["findings"])
    for f in schema["findings"]:
        assert os.path.isabs(f["target"])

    assert (outdir / "findings-report.md").exists()
    assert (outdir / "report.md").exists()
    assert (outdir / "findings.csv").exists()
    assert (outdir / "findings.jsonl").exists()

    # masked by default
    for f in schema["findings"]:
        if f["finding_type"] == "cloud.aws-secret-access-key":
            assert "*" in f["evidence"]
            assert "wJalrXUtnFEMI" not in f["evidence"]


def test_reveal_shows_plaintext(tmp_path):
    (tmp_path / "config.env").write_text("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "--reveal", "-o", str(outdir), "-q"])
    assert rc == 0
    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert any("wJalrXUtnFEMI" in f["evidence"] for f in schema["findings"])


def test_output_files_are_private(tmp_path):
    (tmp_path / "f.txt").write_text("nothing interesting")
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "-o", str(outdir), "-q"])
    assert rc == 0
    assert (outdir.stat().st_mode & 0o777) == 0o700
    for name in os.listdir(outdir):
        assert (outdir / name).stat().st_mode & 0o777 == 0o600


def test_exclude_flag_is_honored(tmp_path):
    (tmp_path / "secret.env").write_text("DB_PASSWORD=Sup3rS3cret-2024!\n")
    (tmp_path / "skip.env").write_text("DB_PASSWORD=Sup3rS3cret-2024!\n")
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--exclude", "skip.env", "--json", "-o", str(outdir), "-q"])
    assert rc == 0
    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert all("skip.env" not in f["target"] for f in schema["findings"])
    assert any("secret.env" in f["target"] for f in schema["findings"])


def test_min_severity_filters_findings(tmp_path):
    (tmp_path / "config.env").write_text("DB_PASSWORD=Sup3rS3cret-2024!\n")
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--min-severity", "critical", "--json", "-o", str(outdir), "-q"])
    assert rc == 0
    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert schema["findings"] == []


def test_console_script_installed_and_runs():
    """Sanity check that the packaged entry point (scansecret on $PATH) works,
    not just calling main() in-process."""
    out = subprocess.run([sys.executable, "-m", "scansecret.cli", "--version"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process-tree check")
def test_process_pool_workers_exit_with_the_cli(tmp_path):
    """The CLI leaves via os._exit; its detection workers must not outlive it.
    Orphaned workers kept the captured stdout/stderr pipes open, so a
    capture_output run hung until the timeout (about one run in three on a
    ~100-file tree before the fix, so this repeats the run)."""
    loot = tmp_path / "loot"
    for i in range(120):
        d = loot / f"d{i % 12}"
        d.mkdir(parents=True, exist_ok=True)
        (d / f"config{i}.php").write_text(f'<?php $db_pass = "Zx9kLm2pQ7w!{i}";\n')
    for n in range(5):
        out = tmp_path / f"out{n}"
        proc = subprocess.run(
            [sys.executable, "-c", "from scansecret.cli import run; run()", str(loot), "-q", "--procs", "4", "-o", str(out), "--format", "json"],
            capture_output=True, timeout=90,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads((out / "report.json").read_text())["summary"]["total"] >= 100


def test_live_output_escapes_control_chars_in_filenames(tmp_path, capsys):
    # a hostile file name must not reach the terminal as raw ESC/OSC sequences
    scan = tmp_path / "scan"
    scan.mkdir()
    (scan / "pass\x1b]0;pwned\x07word.txt").write_text("password = Zq8vLm2XrT5wYb\n")
    out = tmp_path / "out"
    rc = main([str(scan), "-o", str(out), "--no-color", "--procs", "0"])
    assert rc == 0
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\x07" not in err
    assert "\\x1b]0;pwned\\x07" in err
