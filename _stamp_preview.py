#!/usr/bin/env python3
"""Render the stamp look with a throwaway key — no token, no PIN.

Signs a copy of the input PDF with an ephemeral self-signed cert whose CN equals
the real leaf's CN, so %(signer)s renders exactly as in production. Used to
eyeball stamp/layout changes before touching the token.

    ~/venvs/pyhanko/bin/python _stamp_preview.py in.pdf out.pdf
"""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.layout import AxisAlignment, SimpleBoxLayoutRule
from pyhanko.pdf_utils.text import TextBoxStyle
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.sign.signers import PdfSigner
from pyhanko.stamp import TextStampStyle

from bot import (SIGNER_CN, STAMP_CN, STAMP_H, STAMP_MARGIN, STAMP_TEXT,
                 STAMP_W, _Plate, choose_stamp_origin, count_pages,
                 last_page_view, visual_to_pdf_rect)

src, dst = Path(sys.argv[1]), Path(sys.argv[2])
tmp = Path(tempfile.mkdtemp(prefix="stamp-pv-"))
key, crt, der = tmp / "pv.key", tmp / "pv.crt", tmp / "pv.der"
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(crt), "-days", "1",
                "-subj", f"/CN={SIGNER_CN}/O=Example/C=XX"],
               check=True, capture_output=True)
subprocess.run(["openssl", "x509", "-in", str(crt), "-outform", "DER",
                "-out", str(der)], check=True)
signer = signers.SimpleSigner.load(str(key), str(der))

pages = count_pages(src)
vw, vh, px0, py0, rot = last_page_view(src)
spot, sx, sy, ink = choose_stamp_origin(src, pages - 1, vw, vh, STAMP_W, STAMP_H,
                                        STAMP_MARGIN)
bx0, by0, bx1, by1 = visual_to_pdf_rect(sx, sy, STAMP_W, STAMP_H, vw, vh, rot)
box = (px0 + bx0, py0 + by0, px0 + bx1, py0 + by1)
print(f"spot {spot} at ({sx:.0f},{sy:.0f}) rot {rot} ink {ink}")

meta = signers.PdfSignatureMetadata(field_name="Signature1",
                                    reason="Signed via Telegram bot",
                                    location="Israel")
style = TextStampStyle(
    stamp_text=STAMP_TEXT.replace("{ca}", STAMP_CN),
    timestamp_format="%Y-%m-%d %H:%M UTC",
    text_box_style=TextBoxStyle(font_size=7, leading=8, text_color=(0.3, 0.3, 0.3)),
    border_width=1,
    border_color=(0.62, 0.62, 0.62),
    background=_Plate(STAMP_W, STAMP_H),
    background_layout=SimpleBoxLayoutRule(x_align=AxisAlignment.ALIGN_MIN,
                                          y_align=AxisAlignment.ALIGN_MIN),
    background_opacity=0.6,
)
pdf_signer = PdfSigner(meta, signer, stamp_style=style,
                       new_field_spec=SigFieldSpec(sig_field_name="Signature1",
                                                   box=box, on_page=pages - 1))
with src.open("rb") as inf:
    w = IncrementalPdfFileWriter(inf, strict=False)
    out = pdf_signer.sign_pdf(w)
    dst.write_bytes(out.read() if hasattr(out, "read") else out)
print(f"page {vw}x{vh}, box {box} -> {dst}")

# render the last page so the stamp can be inspected
page_png = tmp / "page"
subprocess.run(["pdftoppm", "-f", str(pages), "-l", str(pages), "-r", "200",
                "-png", str(dst), str(page_png)], check=True)
print("render:", *[str(p) for p in sorted(tmp.glob("page*.png"))])
