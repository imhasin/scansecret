#!/usr/bin/env python3
"""Build a small labeled benchmark corpus focused on the format/metadata coverage
fs-sharesift adds on top of plain text scanning: image EXIF/XMP, PDF Info-dict/XMP,
Office docProps, and binary strings-carving - plus a handful of decoys and hostile
inputs to confirm the false-positive guards and crash-safety still hold.

    python bench/make_corpus.py OUTDIR [--seed N]

Nothing here is a live credential: every "secret" is an obviously synthetic,
clearly-fake value generated at run time. OUTDIR gets the files; a sibling
OUTDIR.manifest.json describes ground truth:

    { "<relpath>": {"label": "secret"|"clean", "cls": "<class>"} }

label  whether an auditor should be told about this file at all
cls    what kind (for "secret": which planted value category; for "clean":
       what kind of look-alike/decoy it is)
"""
from __future__ import annotations

import argparse
import io
import json
import os
import random
import string
import struct
import zipfile

ALNUM = string.ascii_letters + string.digits


def _w(root: str, rel: str, data) -> None:
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(p, mode, **({} if mode == "wb" else {"encoding": "utf-8", "newline": ""})) as fh:
        fh.write(data)


def _docx_with_props(body_text: str, core_props: dict, custom_props: dict = None) -> bytes:
    """A minimal but real docx: [Content_Types].xml, word/document.xml, and
    docProps/core.xml (+ docProps/custom.xml if custom properties are given) -
    exactly the files sharesift_core.extract._docprops_text() reads."""
    core_fields = "".join(f"<{k}>{v}</{k}>" for k, v in core_props.items())
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">' + core_fields + "</cp:coreProperties>"
    )
    doc_xml = f'<?xml version="1.0"?><w:document xmlns:w="x"><w:body><w:p><w:r><w:t>{body_text}</w:t></w:r></w:p></w:body></w:document>'
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", doc_xml)
        z.writestr("docProps/core.xml", core_xml)
        if custom_props:
            props_xml = "".join(
                f'<property fmtid="{{D5CDD505-2E9C-101B-9397-08002B2CF9AE}}" pid="{i + 2}" name="{k}">'
                f"<vt:lpwstr>{v}</vt:lpwstr></property>"
                for i, (k, v) in enumerate(custom_props.items())
            )
            custom_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
                'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">' + props_xml + "</Properties>"
            )
            z.writestr("docProps/custom.xml", custom_xml)
    return buf.getvalue()


def _jpeg_with_exif(artist: str = "", copyright_: str = "", xmp: str = "") -> bytes:
    from PIL import Image

    img = Image.new("RGB", (8, 8), color=(80, 140, 200))
    exif = Image.Exif()
    if artist:
        exif[0x013B] = artist  # Artist
    if copyright_:
        exif[0x8298] = copyright_  # Copyright
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    data = buf.getvalue()
    if xmp:
        packet = (
            f'<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">'
            f"{xmp}</x:xmpmeta><?xpacket end=\"w\"?>"
        ).encode("utf-8")
        app1 = b"http://ns.adobe.com/xap/1.0/\x00" + packet
        seg = b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1
        data = data[:2] + seg + data[2:]
    return data


def _truncated_png() -> bytes:
    full = b"\x89PNG\r\n\x1a\n" + os.urandom(200)
    return full[:37]  # cuts mid-chunk: must not hang/crash Pillow's verify()


def _pdf_with_info(author: str, keywords: str) -> bytes:
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>",
        f"<< /Author ({author}) /Keywords ({keywords}) /Producer (fs-sharesift bench) >>".encode("latin-1"),
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = [0]
    for i, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(f"{i} 0 obj\n".encode()); out.write(body); out.write(b"\nendobj\n")
    xref_off = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n".encode())
    out.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n{xref_off}\n%%EOF".encode())
    return out.getvalue()


def _corrupt_pdf() -> bytes:
    return b"%PDF-1.4\n" + os.urandom(300) + b"\n%%EOF"


def build(root: str, seed: int) -> dict:
    r = random.Random(seed)
    manifest: dict = {}

    def secret(rel: str, cls: str, data):
        _w(root, rel, data)
        manifest[rel] = {"label": "secret", "cls": cls}

    def clean(rel: str, cls: str, data):
        _w(root, rel, data)
        manifest[rel] = {"label": "clean", "cls": cls}

    def randtok(n=20):
        return "".join(r.choice(ALNUM) for _ in range(n))

    # ---- image EXIF -------------------------------------------------------
    secret(
        "images/signed_by_admin.jpg", "exif-artist",
        _jpeg_with_exif(artist="jsmith-admin", copyright_=f"deploy-key:{randtok(24)}"),
    )
    secret(
        "images/with_xmp.jpg", "exif-xmp",
        _jpeg_with_exif(artist="ops-bot", xmp=f'<rdf:RDF xmlns:rdf="x"><rdf:Description>svc_password={randtok(16)}</rdf:Description></rdf:RDF>'),
    )
    clean("images/vacation.jpg", "exif-clean", _jpeg_with_exif(artist="", copyright_=""))
    # A populated Artist/Copyright field is, by the identity-disclosure rule's own
    # design, always worth a LOW-severity "go look" - that rule's job is exactly
    # to surface who made/owns a file, so the only honest "clean" decoy here is a
    # value that the rule's stopword list already recognises as non-identifying.
    clean("images/stock_photo.jpg", "exif-stopword-author", _jpeg_with_exif(artist="Unknown", copyright_="Administrator"))

    # ---- PDF Info dict / XMP ------------------------------------------------
    secret("docs/internal_report.pdf", "pdf-author", _pdf_with_info(author="jane.doe", keywords=f"api_key={randtok(20)}"))
    clean("docs/public_brochure.pdf", "pdf-clean", _pdf_with_info(author="Marketing", keywords="brochure, public"))

    # ---- Office docProps ---------------------------------------------------
    secret(
        "office/budget.docx", "docprops-custom",
        _docx_with_props("Quarterly budget review.", {"dc:creator": "mchen", "cp:lastModifiedBy": "mchen"},
                          custom_props={"VPN_PASSWORD": f"Corp-{randtok(10)}!"}),
    )
    secret(
        "office/runbook.docx", "docprops-creator",
        _docx_with_props("Deploy runbook.", {"dc:creator": "svc_deploy", "Company": "Corp Internal IT"}),
    )
    # Same reasoning as stock_photo.jpg above: a populated creator/company field
    # always deserves a LOW-severity look, so the "clean" case here is a value
    # the rule's own stopword list already treats as non-identifying.
    clean(
        "office/template.docx", "docprops-stopword-creator",
        _docx_with_props("Standard template body.", {"dc:creator": "Microsoft Office", "Manager": "n/a"}),
    )

    # ---- binary strings carving --------------------------------------------
    blob = bytearray(os.urandom(4096))
    marker = f"\n\nDB_CONN=postgres://svc_app:{randtok(18)}@10.0.0.5/prod\n\n".encode()
    blob[2000:2000 + len(marker)] = marker
    secret("bin/core.dmp", "binary-strings", bytes(blob))
    clean("bin/random.bin", "binary-noise", os.urandom(4096))

    # ---- plain-text decoys (sanity check on existing false-positive guards) -
    # .env is flagged by a path rule (dotenv files are conventionally where real
    # secrets live) independent of content, so this is an expected hit, not a
    # content-based false positive - the placeholder values inside it are the
    # actual decoy, confirming they don't ALSO fire a content rule on top of
    # the path flag.
    secret("text/example.env", "dotenv-path-flag", "API_KEY=your-api-key-here\nADMIN_EMAIL=admin@example.com\n")
    clean("text/readme.md", "prose", "# Setup\nSet DB_PASSWORD in your local .env before running tests.\n")

    # ---- hostile inputs: must degrade gracefully, never hang or crash -------
    clean("hostile/truncated.png", "hostile-truncated-image", _truncated_png())
    clean("hostile/corrupt.pdf", "hostile-corrupt-pdf", _corrupt_pdf())
    zbomb = io.BytesIO()
    with zipfile.ZipFile(zbomb, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("docProps/core.xml", "<cp:coreProperties>" + ("A" * 50_000_000) + "</cp:coreProperties>")
    clean("hostile/zip_bomb.docx", "hostile-zip-bomb", zbomb.getvalue())
    clean("hostile/not_really_an_image.jpg", "hostile-magic-mismatch", b"\xff\xd8\xff" + os.urandom(64))

    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("outdir")
    ap.add_argument("--seed", type=int, default=1337)
    args = ap.parse_args()
    manifest = build(args.outdir, args.seed)
    with open(args.outdir.rstrip("/\\") + ".manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    secrets = sum(1 for v in manifest.values() if v["label"] == "secret")
    print(f"{len(manifest)} files ({secrets} secret, {len(manifest) - secrets} clean) -> {args.outdir}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
