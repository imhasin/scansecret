"""End-to-end smoke tests for the format/metadata coverage scansecret adds:
image EXIF, PDF Info dict, Office docProps, and binary strings-carving. Builds
tiny real fixtures of each format directly (not via bench/make_corpus.py,
which is a separate, larger benchmark corpus) so these keep working even if
the benchmark corpus changes shape.
"""
from __future__ import annotations

import io
import json
import os
import zipfile

import pytest

from scansecret.cli import main

PIL = pytest.importorskip("PIL", reason="Pillow not installed")


def _jpeg_with_artist(artist: str) -> bytes:
    from PIL import Image

    img = Image.new("RGB", (4, 4), color=(10, 20, 30))
    exif = Image.Exif()
    exif[0x013B] = artist  # Artist tag
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def _docx_with_core_creator(creator: str) -> bytes:
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator>{creator}</dc:creator></cp:coreProperties>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", '<w:document xmlns:w="x"><w:body/></w:document>')
        z.writestr("docProps/core.xml", core_xml)
    return buf.getvalue()


def test_image_exif_artist_is_detected(tmp_path):
    (tmp_path / "photo.jpg").write_bytes(_jpeg_with_artist("jsmith-admin"))
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "-o", str(outdir), "-q"])
    assert rc == 0
    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert any("metadata-identity" in f["finding_type"] for f in schema["findings"])


def test_office_docprops_creator_is_detected(tmp_path):
    (tmp_path / "report.docx").write_bytes(_docx_with_core_creator("mchen"))
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "-o", str(outdir), "-q"])
    assert rc == 0
    schema = json.loads((outdir / "findings.schema.json").read_text())
    assert any("metadata-identity" in f["finding_type"] for f in schema["findings"])


def test_binary_strings_carving_is_on_by_default_and_can_be_turned_off(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    blob = bytearray(os.urandom(2048))
    marker = b"\nDB_PASSWORD=Sup3rS3cret-2024!\n"
    blob[500:500 + len(marker)] = marker
    (src / "core.dmp").write_bytes(bytes(blob))

    outdir1 = tmp_path / "out_default"
    assert main([str(src), "--json", "-o", str(outdir1), "-q"]) == 0
    schema1 = json.loads((outdir1 / "findings.schema.json").read_text())
    assert any(f["severity"] in ("high", "medium") for f in schema1["findings"])  # carved by default

    outdir2 = tmp_path / "out_text_only"
    assert main([str(src), "--mode", "normal", "--no-scan-binaries", "--json", "-o", str(outdir2), "-q"]) == 0
    schema2 = json.loads((outdir2 / "findings.schema.json").read_text())
    assert not any(f["severity"] in ("high", "medium") for f in schema2["findings"])


def test_corrupt_image_does_not_crash(tmp_path):
    (tmp_path / "corrupt.jpg").write_bytes(b"\xff\xd8\xff" + os.urandom(40))
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "-o", str(outdir), "-q"])
    assert rc == 0  # must not raise


def test_corrupt_zip_office_does_not_crash(tmp_path):
    (tmp_path / "corrupt.docx").write_bytes(b"PK\x03\x04" + os.urandom(100))
    outdir = tmp_path / "out"
    rc = main([str(tmp_path), "--json", "-o", str(outdir), "-q"])
    assert rc == 0
