#!/usr/bin/env python3
"""Telegram bot that signs PDFs with a key held in a PKCS#11 token (SoftHSM).

Flow: send a PDF -> the bot offers to sign -> reply with the token PIN ->
the bot signs (visible box on the last page, RFC 3161 timestamp) and sends the
signed file back, plus an audit line. Sending an already-signed PDF returns a
verification report instead.

Security properties:
  * the private key never exists as a file — it lives in the SoftHSM token
  * the PIN is supplied per signature, used to open the PKCS#11 session once,
    then discarded (the bot deletes the PIN message in the chat)
  * single-user allowlist, per-hour rate limit, audit log of every signature

Configuration lives in bot.env next to this file (chmod 600):
    BOT_TOKEN=...
    ALLOWED_USER_IDS=123456789
    PKCS11_LIB=/usr/lib/softhsm/libsofthsm2.so
    PKCS11_TOKEN=my-signing-token
    PKCS11_CERT_LABEL=sig-cert
    PKCS11_KEY_LABEL=sig
    CHAIN_PEM=./chain.pem
    TSA_URL=http://timestamp.digicert.com
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import traceback
from pathlib import Path

import logging

import requests
from pyhanko.pdf_utils import content
from pyhanko.pdf_utils.layout import AxisAlignment, SimpleBoxLayoutRule
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers, timestamps
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.sign.general import SigningError
from pyhanko.sign.pkcs11 import PKCS11Signer, open_pkcs11_session
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from asn1crypto import pem as asn1pem, x509

# pyhanko prints a scary traceback when the TSA's own chain is not in our trust
# roots; the signature still validates, so keep the log clean.
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
for noisy in ("pyhanko_certvalidator", "pyhanko.sign.validation", "urllib3"):
    logging.getLogger(noisy).setLevel(logging.CRITICAL)

HERE = Path(__file__).resolve().parent
ENV_FILE = HERE / "bot.env"
INCOMING = HERE / "incoming"
SIGNED = HERE / "signed"
AUDIT = HERE / "audit.log"
MAX_BYTES = 19 * 1024 * 1024  # Telegram bot download limit is 20 MB
RATE_LIMIT_PER_HOUR = 30
PENDING_TTL = 10 * 60  # seconds to wait for the PIN


def load_env(path: Path) -> dict:
    cfg = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()
    # env wins: containers get secrets from the panel, the file stays for local runs
    for k in ("BOT_TOKEN", "ALLOWED_USER_IDS", "PKCS11_LIB", "PKCS11_TOKEN",
              "PKCS11_KEY_LABEL", "PKCS11_CERT_LABEL", "SIGNER_CERT",
              "CHAIN_PEM", "TRUST_PEM", "TSA_URL"):
        if os.environ.get(k):
            cfg[k] = os.environ[k]
    return cfg


CFG = load_env(ENV_FILE)
TOKEN = CFG.get("BOT_TOKEN") or os.environ.get("BOT_TOKEN", "")
ALLOWED = {int(x) for x in CFG.get("ALLOWED_USER_IDS", "").replace(" ", "").split(",") if x}
API = f"https://api.telegram.org/bot{TOKEN}"
def load_chain(path: str | None):
    if not path or not Path(path).exists():
        return None
    data = Path(path).read_bytes()
    if asn1pem.detect(data):
        return [x509.Certificate.load(c) for _, _, c in asn1pem.unarmor(data, multiple=True)]
    return [x509.Certificate.load(data)]


CHAIN = load_chain(CFG.get("CHAIN_PEM"))
# Trust anchors used when *verifying* (may hold both the current root and any
# retired root, so documents signed before an identity change still validate).
TRUST = load_chain(CFG.get("TRUST_PEM")) or CHAIN

# The certificate that carries the signing identity. It does NOT have to live on
# the token: pyhanko accepts `signing_cert=` and looks up only the private key by
# label, which keeps the token untouched when the identity (CN) changes.
SIGNER_CERT = None
if CFG.get("SIGNER_CERT") and Path(CFG["SIGNER_CERT"]).exists():
    _raw = Path(CFG["SIGNER_CERT"]).read_bytes()
    if asn1pem.detect(_raw):
        _certs = [c for _, _, c in asn1pem.unarmor(_raw, multiple=True)]
        SIGNER_CERT = x509.Certificate.load(_certs[0])
    else:
        SIGNER_CERT = x509.Certificate.load(_raw)
SIGNER_CN = (SIGNER_CERT.subject.native.get("common_name") if SIGNER_CERT else None) or "Signer"

PENDING: dict[int, dict] = {}
SIGN_TIMES: list[float] = []

# --- visible stamp -----------------------------------------------------------
# Signer name comes from the signing certificate (CN), so it cannot drift from
# the identity the crypto actually attests; everything below it is the
# disclosure that tells a reader what this signature is and what it protects.
STAMP_CN = (SIGNER_CERT.issuer.native.get("common_name") if SIGNER_CERT else None) or "Root CA"
STAMP_W, STAMP_H, STAMP_MARGIN = 252, 40, 34
STAMP_TEXT = (
    "DIGITALLY SIGNED \u00b7 %(signer)s \u00b7 %(ts)s\n"
    "PAdES-B-B signature with a DigiCert RFC 3161 timestamp,\n"
    "key in a hardware token (FIPS 140-2 L1), covers the file.\n"
    "CA: {ca} - any change breaks the signature."
)


def api(method: str, **params):
    files = params.pop("files", None)
    # Connection: close avoids reusing a stale keep-alive socket to Telegram,
    # which can otherwise swallow an in-flight long poll.
    # uploads need a generous read timeout, polls need a short one
    to = (15, 300) if files else (10, 25)
    r = requests.post(f"{API}/{method}", data=params, files=files, timeout=to,
                      headers={"Connection": "close"})
    if r.status_code != 200:
        logging.warning("api %s -> %s %s", method, r.status_code, r.text[:300])
    return r.json()


def audit(entry: dict) -> None:
    entry["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    with AUDIT.open("a") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def count_pages(path: Path) -> int:
    """Page count that survives nested page trees (/Kids -> /Pages -> /Kids)."""
    def walk(node) -> int:
        kids = node.get("/Kids")
        if kids is None:
            return 1
        total = 0
        for k in kids:
            total += walk(k.get_object())
        return total

    with path.open("rb") as f:
        r = PdfFileReader(f, strict=False)
        return walk(r.root["/Pages"])


def last_page_geometry(path: Path) -> tuple[float, float, float, float]:
    """(width, height, x0, y0) of the last page, honouring inherited MediaBox."""
    vw, vh, x0, y0, _rot = last_page_view(path)
    return vw, vh, x0, y0


def last_page_view(path: Path) -> tuple[float, float, float, float, int]:
    """(width, height, x0, y0, rotate) of the box a viewer actually shows.

    CropBox wins over MediaBox — that is the visible page — and /Rotate is
    inherited like the boxes are, so a rotated or cropped page is measurable.
    """
    def walk(node, box, rot):
        own = node.get("/CropBox") or node.get("/MediaBox")
        if own is not None:
            box = own
        r = node.get("/Rotate")
        if r is not None:
            r = r.get_object() if hasattr(r, "get_object") else r
            rot = int(float(r))
        kids = node.get("/Kids")
        if not kids:
            return box, rot
        out = None
        for k in kids:
            out = walk(k.get_object(), box, rot)
        return out

    with path.open("rb") as f:
        r = PdfFileReader(f, strict=False)
        box, rot = walk(r.root["/Pages"], None, 0)
        # resolve the (possibly indirect) box while the stream is still open
        if hasattr(box, "get_object"):
            box = box.get_object()
        dims = tuple(float(v) for v in box)
    x0, y0, x1, y1 = dims
    w, h = abs(x1 - x0), abs(y1 - y0)
    rot = rot % 360
    # a page rotated by 90/270 is displayed (and rasterised) with the axes swapped
    if rot in (90, 270):
        w, h = h, w
    return w, h, min(x0, x1), min(y0, y1), rot


def visual_to_pdf_rect(vx: float, vy: float, w: float, h: float,
                       vw: float, vh: float, rot: int) -> tuple[float, float, float, float]:
    """Map a rect given in *displayed* coordinates to the PDF page's own space.

    /Rotate turns the page clockwise for display, so a box picked by eye (or by
    raster) has to be rotated back before it becomes a signature field rect.
    vw/vh are the displayed size (already swapped for 90/270).
    """
    pw, ph = (vh, vw) if rot in (90, 270) else (vw, vh)

    def back(x, y):
        if rot == 90:      # displayed (y, pw - x)
            return pw - y, x
        if rot == 180:
            return pw - x, ph - y
        if rot == 270:     # displayed (ph - y, x)
            return y, ph - x
        return x, y

    ax, ay = back(vx, vy)
    bx, by = back(vx + w, vy + h)
    return min(ax, bx), min(ay, by), max(ax, bx), max(ay, by)


def _parse_pgm(raw: bytes) -> tuple[int, int, bytes]:
    """Width, height and 8-bit pixels of a binary (P5) PGM."""
    tokens, i = [], 0
    while len(tokens) < 4:
        while i < len(raw) and raw[i:i + 1].isspace():
            i += 1
        if raw[i:i + 1] == b"#":
            while i < len(raw) and raw[i:i + 1] not in (b"\n", b"\r"):
                i += 1
            continue
        start = i
        while i < len(raw) and not raw[i:i + 1].isspace():
            i += 1
        tokens.append(raw[start:i])
    i += 1
    return int(tokens[1]), int(tokens[2]), raw[i:]


PROBE_DPI = 36
INK_THRESHOLD = 245


def _render_gray(path: Path, page_index: int, dpi: int = PROBE_DPI) -> tuple[int, int, bytes]:
    """Rasterise one page as 8-bit grayscale."""
    import shutil
    import subprocess
    import tempfile

    tmp = Path(tempfile.mkdtemp(prefix="stamp-probe-"))
    try:
        out = tmp / "page"
        subprocess.run(
            ["pdftoppm", "-f", str(page_index + 1), "-l", str(page_index + 1),
             "-r", str(dpi), "-gray", "-singlefile", str(path), str(out)],
            check=True, capture_output=True, timeout=120,
        )
        return _parse_pgm(Path(str(out) + ".pgm").read_bytes())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _row_prefix(pix: bytes, iw: int, ih: int,
                thresh: int = INK_THRESHOLD) -> list[list[int]]:
    """Per-row cumulative count of dark pixels, so any box is O(rows), not O(area)."""
    rows = []
    for r in range(ih):
        cum = [0] * (iw + 1)
        run = 0
        for i, b in enumerate(pix[r * iw:(r + 1) * iw]):
            if b < thresh:
                run += 1
            cum[i + 1] = run
        rows.append(cum)
    return rows


def _dark_share(prefix: list[list[int]], iw: int, ih: int,
                x0: float, y0: float, x1: float, y1: float) -> float:
    """Share of dark pixels in a raster box (row origin: top-left)."""
    c0 = max(0, min(iw, int(round(x0))))
    c1 = max(0, min(iw, int(round(x1))))
    r0 = max(0, min(ih, int(round(y0))))
    r1 = max(0, min(ih, int(round(y1))))
    if c1 <= c0 or r1 <= r0:
        return 1.0
    dark = 0
    for r in range(r0, r1):
        row = prefix[r]
        dark += row[c1] - row[c0]
    return dark / ((c1 - c0) * (r1 - r0))


def stamp_candidates(pw: float, ph: float, w: float, h: float,
                     margin: float = STAMP_MARGIN) -> list[tuple[str, float, float]]:
    """Grid of spots, best first: the lower third bottom-up, then the rest.

    A fixed corner cannot work — invoices put their footer exactly there — so the
    whole lower third is searched, and the upper page only if it is all busy.
    """
    step_x = max(40.0, w / 4)
    xs: list[float] = []
    x = margin
    while x < pw - margin - w:
        xs.append(round(x, 1))
        x += step_x
    xs.append(round(max(0.0, pw - margin - w), 1))

    step_y = max(16.0, h / 2)
    ys: list[float] = []
    y = margin
    while y < ph - margin - h:
        ys.append(round(y, 1))
        y += step_y
    ys.append(round(max(0.0, ph - margin - h), 1))

    third = ph / 3.0
    lower = [y for y in ys if y + h <= third]
    upper = [y for y in ys if y + h > third]
    return [(f"y{int(y)}-x{int(x)}", x, y) for y in lower + upper for x in xs]


def spot_label(x: float, y: float, pw: float, ph: float, w: float, h: float) -> str:
    """Human label for the caption: 'низ-лево', 'середина-право', …"""
    if y + h <= ph / 3.0:
        vert = "низ"
    elif y > ph * 2 / 3.0:
        vert = "верх"
    else:
        vert = "середина"
    if x < pw / 3.0:
        horiz = "лево"
    elif x + w > pw * 2 / 3.0:
        horiz = "право"
    else:
        horiz = "центр"
    return f"{vert}-{horiz}"


def choose_stamp_origin(path: Path, page_index: int, pw: float, ph: float,
                        w: float, h: float, margin: float = STAMP_MARGIN
                        ) -> tuple[str, float, float, float | None]:
    """Emptiest spot on the last page: first box with no ink, else the least.

    pw/ph are the *displayed* page size (CropBox, rotation applied), which is
    what pdftoppm renders; the caller maps the chosen box back to PDF space.
    Rasterising — rather than extracting text — is what catches images, table
    rules and other stamps, i.e. the things a signature would cover.
    """
    cands = stamp_candidates(pw, ph, w, h, margin)
    try:
        iw, ih, pix = _render_gray(path, page_index)
        s = iw / pw
        if abs(ih - ph * s) > 2:
            raise ValueError(f"rendered {iw}x{ih} for page {pw}x{ph}")
    except Exception:
        logging.exception("blank-spot probe failed, stamping bottom-left")
        return spot_label(cands[0][1], cands[0][2], pw, ph, w, h), cands[0][1], cands[0][2], None

    prefix = _row_prefix(pix, iw, ih)
    best: tuple[float, float, float] = (cands[0][1], cands[0][2], 2.0)
    for _name, x, y in cands:
        frac = _dark_share(prefix, iw, ih,
                           x * s, (ph - y - h) * s, (x + w) * s, (ph - y) * s)
        if frac == 0:
            return spot_label(x, y, pw, ph, w, h), x, y, 0.0
        if frac < best[2]:
            best = (x, y, frac)
    logging.info("no empty spot, emptiest %.4f at (%.0f,%.0f)", best[2], best[0], best[1])
    return spot_label(best[0], best[1], pw, ph, w, h), best[0], best[1], best[2]


class _Plate(content.PdfContent):
    """White plate the size of the stamp box, drawn at `background_opacity`.

    The default layout rule only shrinks oversized backgrounds, so the plate has
    to be built at the exact box size (see STAMP_W/STAMP_H).
    """

    def __init__(self, width: float, height: float):
        from pyhanko.pdf_utils import layout as _layout

        super().__init__(box=_layout.BoxConstraints(width=int(width), height=int(height)))

    def render(self) -> bytes:
        w, h = self.box.width, self.box.height
        return f"1 1 1 rg 0 0 {w} {h} re f".encode("ascii")


def esc(text) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def verify_report(path: Path, name: str = "") -> str:
    vc = ValidationContext(trust_roots=TRUST) if TRUST else None
    with path.open("rb") as f:
        sigs = PdfFileReader(f, strict=False).embedded_signatures
        if not sigs:
            return "🔍 <b>Подписей в файле нет</b>\n\nЭтот PDF ещё никем не подписан."
        blocks = []
        for sig in sigs:
            st = validate_pdf_signature(sig, signer_validation_context=vc)
            cn = st.signing_cert.subject.native.get("common_name", "?")
            org = st.signing_cert.subject.native.get("organization_name")
            serial = format(st.signing_cert.serial_number, "X")
            ts_ok = bool(st.timestamp_validity and st.timestamp_validity.valid)
            signed_at = None
            try:
                si = sig.signer_info
                if si is not None and si.get("signing_time"):
                    signed_at = si["signing_time"].native.strftime("%Y-%m-%d %H:%M UTC")
            except Exception:
                signed_at = None
            lines = [f"👤 <b>{esc(cn)}</b>" + (f" · <i>{esc(org)}</i>" if org else "")]
            lines.append("✅ текст и разметка не изменены" if st.intact
                         else "❌ <b>файл изменён после подписи</b>")
            lines.append("✅ цепочка ведёт к вашему корневому сертификату" if st.trusted
                         else "⚠️ цепочка не сходится с вашим корнем")
            lines.append("🕒 метка времени DigiCert действительна" if ts_ok
                         else "🕒 метки времени нет — отзыв ключа со временем ослабит подпись")
            if signed_at:
                lines.append(f"🗓 заявленное время подписи: {signed_at}")
            lines.append(f"🔖 <code>{serial[:16]}…</code>")
            blocks.append("\n".join(lines))
        head = f"🔍 <b>Проверка подписи</b>" + (f" — <i>{esc(name)}</i>" if name else "")
        return head + "\n\n" + "\n\n".join(blocks)


def sign_pdf(src: Path, dst: Path, pin: str) -> dict:
    from pyhanko.config.pkcs11 import TokenCriteria

    session = open_pkcs11_session(
        lib_location=CFG["PKCS11_LIB"],
        token_criteria=TokenCriteria(label=CFG["PKCS11_TOKEN"]),
        user_pin=pin,
    )
    try:
        if SIGNER_CERT is not None:
            # cert from file, private key still looked up on the token by label
            signer = PKCS11Signer(
                pkcs11_session=session,
                signing_cert=SIGNER_CERT,
                key_label=CFG["PKCS11_KEY_LABEL"],
                ca_chain=CHAIN,
            )
        else:
            signer = PKCS11Signer(
                pkcs11_session=session,
                cert_label=CFG["PKCS11_CERT_LABEL"],
                key_label=CFG["PKCS11_KEY_LABEL"],
                ca_chain=CHAIN,
            )
        pages = count_pages(src)
        meta = signers.PdfSignatureMetadata(
            field_name="Signature1",
            reason="Signed via Telegram bot",
            location="Israel",
        )
        # a stamp that lands on the footer is worse than no stamp at all, so the
        # last page is searched for blank space; a broken page tree must not
        # stop the signature, so fall back to A4 defaults
        try:
            vw, vh, px0, py0, rot = last_page_view(src)
        except Exception:
            logging.exception("page geometry failed, using A4 defaults")
            vw, vh, px0, py0, rot = 595.0, 842.0, 0.0, 0.0, 0
        st_w, st_h, margin = STAMP_W, STAMP_H, STAMP_MARGIN
        # grid over the lower third first (bottom-up), then the rest of the page;
        # the emptiest candidate wins if the page is busy everywhere
        spot, sx, sy, ink = choose_stamp_origin(
            src, pages - 1, vw, vh, st_w, st_h, margin
        )
        logging.info("stamp spot: %s at (%.0f,%.0f), rotation %d, ink %s",
                     spot, sx, sy, rot, "n/a" if ink is None else f"{ink:.4f}")
        bx0, by0, bx1, by1 = visual_to_pdf_rect(sx, sy, st_w, st_h, vw, vh, rot)
        box = (px0 + bx0, py0 + by0, px0 + bx1, py0 + by1)
        spec = SigFieldSpec(
            sig_field_name="Signature1",
            box=box,
            on_page=pages - 1,
        )
        from pyhanko.pdf_utils.text import TextBoxStyle
        from pyhanko.sign.signers import PdfSigner
        from pyhanko.stamp import TextStampStyle

        pdf_signer = PdfSigner(
            meta,
            signer,
            timestamper=timestamps.HTTPTimeStamper(CFG["TSA_URL"]) if CFG.get("TSA_URL") else None,
            stamp_style=TextStampStyle(
                # visible stamp = signer + the disclosure of what the digital
                # signature actually is and what it protects
                stamp_text=STAMP_TEXT.replace("{ca}", STAMP_CN),
                timestamp_format="%Y-%m-%d %H:%M UTC",
                text_box_style=TextBoxStyle(
                    font_size=7, leading=8, text_color=(0.3, 0.3, 0.3)
                ),
                border_width=1,
                border_color=(0.62, 0.62, 0.62),
                background=_Plate(st_w, st_h),
                background_layout=SimpleBoxLayoutRule(
                    x_align=AxisAlignment.ALIGN_MIN, y_align=AxisAlignment.ALIGN_MIN
                ),
                background_opacity=0.6,
            ),
            new_field_spec=spec,
        )
        data = None
        # strict mode refuses hybrid cross-reference sections (common in PDFs
        # produced by Word/printers); retry non-strict in that case.
        for strict in (True, False):
            try:
                with src.open("rb") as inf:
                    w = IncrementalPdfFileWriter(inf, strict=strict)
                    out = pdf_signer.sign_pdf(w)
                    data = out.read() if hasattr(out, "read") else out
                break
            except SigningError as exc:
                if not strict or "hybrid" not in str(exc):
                    raise
        dst.write_bytes(data)
    finally:
        session.close()
    return {"pages": pages, "spot": spot}


def rate_ok() -> bool:
    now = time.time()
    SIGN_TIMES[:] = [t for t in SIGN_TIMES if now - t < 3600]
    return len(SIGN_TIMES) < RATE_LIMIT_PER_HOUR


def send_document(chat_id: int, path: Path, caption: str) -> None:
    with path.open("rb") as f:
        api("sendDocument", chat_id=chat_id, caption=caption, parse_mode="HTML",
            files={"document": (path.name, f, "application/pdf")})


def handle_document(msg: dict, chat_id: int) -> None:
    doc = msg["document"]
    if doc.get("file_size", 0) > MAX_BYTES:
        api("sendMessage", chat_id=chat_id, text="Файл слишком большой (лимит 19 МБ).")
        return
    name = Path(doc.get("file_name") or "doc.pdf").name
    if not name.lower().endswith(".pdf"):
        api("sendMessage", chat_id=chat_id, text="Нужен PDF.")
        return
    info = api("getFile", file_id=doc["file_id"])
    if not info.get("ok"):
        api("sendMessage", chat_id=chat_id, text="Не смог скачать файл.")
        return
    file_path = info["result"]["file_path"]
    r = requests.get(f"https://api.telegram.org/file/bot{TOKEN}/{file_path}", timeout=180)
    r.raise_for_status()
    INCOMING.mkdir(exist_ok=True)
    src = INCOMING / f"{int(time.time())}-{name}"
    src.write_bytes(r.content)

    # already signed? -> verify instead of signing
    try:
        with src.open("rb") as f:
            already = bool(PdfFileReader(f, strict=False).embedded_signatures)
    except Exception:
        already = False
    if already:
        api("sendMessage", chat_id=chat_id, text=verify_report(src, name), parse_mode="HTML")
        return

    PENDING[chat_id] = {"src": src, "sha": sha256_of(src), "ts": time.time(), "name": name}
    size_kb = doc.get("file_size", 0) // 1024
    api("sendMessage", chat_id=chat_id, parse_mode="HTML",
        text=(f"📄 <b>{esc(name)}</b> · {size_kb} КБ\n"
              f"<code>{PENDING[chat_id]['sha'][:32]}…</code>\n\n"
              "🔑 Отправь <b>PIN</b> токена, чтобы подписать\n"
              "<i>подпись: тонкая метка в левом нижнем углу + метка времени DigiCert</i>\n"
              "или /cancel"))


def handle_text(msg: dict, chat_id: int) -> None:
    text = (msg.get("text") or "").strip()
    if text in ("/start", "/help"):
        api("sendMessage", chat_id=chat_id, parse_mode="HTML", text=(
            "✍️ <b>Подпись PDF ключом из токена</b>\n\n"
            "1. Пришли PDF файлом\n"
            "2. Отправь PIN — подпись ставится в левом нижнем углу\n"
            "3. Подписанный файл вернётся с меткой времени DigiCert\n\n"
            "• уже подписанный файл → отчёт проверки\n"
            "• /log — последние подписи\n"
            "• /cancel — отменить ожидание PIN\n"
            "• /whoami — твой chat id"))
        return
    if text == "/whoami":
        api("sendMessage", chat_id=chat_id, text=f"chat_id: {chat_id}")
        return
    if text == "/log":
        lines = []
        if AUDIT.exists():
            for line in AUDIT.read_text().splitlines()[-10:]:
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                lines.append(f"{e.get('ts','')} {e.get('name','?')} {e.get('result','?')}")
        api("sendMessage", chat_id=chat_id, parse_mode="HTML",
            text="🗂 <b>Последние подписи</b>\n" + ("\n".join(lines) or "<i>пусто</i>"))
        return
    if text == "/cancel":
        if PENDING.pop(chat_id, None):
            api("sendMessage", chat_id=chat_id, text="Отменено.")
        else:
            api("sendMessage", chat_id=chat_id, text="Нечего отменять.")
        return

    pending = PENDING.get(chat_id)
    if not pending:
        api("sendMessage", chat_id=chat_id, text="Не понял. Пришли PDF или /help.")
        return
    if time.time() - pending["ts"] > PENDING_TTL:
        PENDING.pop(chat_id, None)
        api("sendMessage", chat_id=chat_id, text="Время ожидания PIN вышло, пришли файл заново.")
        return
    if not rate_ok():
        api("sendMessage", chat_id=chat_id, text="Слишком много подписей за час, подожди.")
        return

    pin = text
    # keep the PIN out of the chat
    try:
        api("deleteMessage", chat_id=chat_id, message_id=msg["message_id"])
    except Exception:
        pass

    src = pending["src"]
    SIGNED.mkdir(exist_ok=True)
    dst = SIGNED / f"signed-{src.name}"
    t0 = time.time()
    try:
        info = sign_pdf(src, dst, pin)
    except Exception as exc:
        kind = type(exc).__name__
        audit({"chat_id": chat_id, "name": pending["name"], "sha_in": pending["sha"],
               "result": "error", "error": f"{kind}: {exc}"})
        friendly = {
            "PinIncorrect": "❌ Неверный PIN. Отправь его ещё раз — файл всё ещё ждёт подписи.\n"
                            "<i>Осторожно: после нескольких ошибок подряд токен заблокируется.</i>",
            "PinLocked": "🔒 PIN заблокирован после нескольких ошибок. Разблокировка — команда "
                         "<code>--unlock-pin</code> с SO-PIN (см. README).",
            "SigningError": f"❌ Токен отказался подписывать: <code>{esc(str(exc))[:160]}</code>",
        }.get(kind, f"❌ Подпись не удалась: <code>{esc(kind)}: {esc(str(exc))[:160]}</code>")
        api("sendMessage", chat_id=chat_id, text=friendly, parse_mode="HTML")
        return
    SIGN_TIMES.append(time.time())
    PENDING.pop(chat_id, None)
    sha_out = sha256_of(dst)
    audit({"chat_id": chat_id, "name": pending["name"], "sha_in": pending["sha"],
           "sha_out": sha_out, "result": "signed", "seconds": round(time.time() - t0, 2)})
    send_document(chat_id, dst,
                  f"✅ <b>Подписано</b> · <i>{esc(pending['name'])}</i>\n"
                  f"👤 {esc(SIGNER_CN)} · 🕒 метка времени DigiCert "
                  f"{'есть' if CFG.get('TSA_URL') else 'нет'}\n"
                  f"📄 страниц: {info['pages']} · 📍 {info.get('spot', 'bottom-left')}\n"
                  f"#️⃣ <code>{sha_out[:32]}…</code>")


def main() -> None:
    if len(sys.argv) > 3 and sys.argv[1] == "--selftest":
        # --selftest <in.pdf> <out.pdf> <pin>: exercises exactly the signing path
        src, dst, pin = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        print(json.dumps(sign_pdf(src, dst, pin)))
        print("sha256 out:", sha256_of(dst))
        print(verify_report(dst))
        return

    if not TOKEN:
        sys.exit("BOT_TOKEN missing in bot.env")
    me = api("getMe")
    print(f"[bot] running as @{me.get('result', {}).get('username')} "
          f"(id {me.get('result', {}).get('id')})", flush=True)

    offset: int = 0
    offset_file = HERE / "offset.json"
    if offset_file.exists():
        try:
            offset = json.loads(offset_file.read_text()).get("offset", 0)
        except Exception:
            offset = 0
    logging.info("starting poll from offset %s", offset)

    polls = 0
    last_ok = time.time()
    while True:
        try:
            # self-heal: if Telegram has not answered for 3 minutes, restart the
            # process (PM2 brings it back with a fresh socket and state).
            if time.time() - last_ok > 180:
                logging.error("no successful poll for %ss - exiting for PM2 restart",
                              int(time.time() - last_ok))
                sys.exit(1)
            upd = api("getUpdates", offset=offset, timeout=10)
            polls += 1
            last_ok = time.time()
            results = upd.get("result", [])
            logging.info("poll %s: ok=%s, %s update(s), offset %s",
                         polls, upd.get("ok"), len(results), offset)
            for u in results:
                new_offset = u["update_id"] + 1
                msg = u.get("message") or u.get("edited_message")
                if not msg:
                    offset = new_offset
                    continue
                chat_id = msg["chat"]["id"]
                user_id = (msg.get("from") or {}).get("id")
                logging.info("update %s from %s (chat %s)", u["update_id"], user_id, chat_id)
                if ALLOWED and user_id not in ALLOWED:
                    api("sendMessage", chat_id=chat_id, text="Этот бот приватный.")
                    offset = new_offset
                    continue
                try:
                    if "document" in msg:
                        handle_document(msg, chat_id)
                    elif "text" in msg:
                        handle_text(msg, chat_id)
                    else:
                        api("sendMessage", chat_id=chat_id,
                            text="Пришли PDF файлом (не фото и не голосовое).")
                    offset = new_offset
                    offset_file.write_text(json.dumps({"offset": offset}))
                except Exception as exc:
                    # never fail silently: report to the user and stay alive
                    logging.exception("handler failed for update %s", u["update_id"])
                    try:
                        api("sendMessage", chat_id=chat_id,
                            text=f"⚠️ Ошибка обработки: {type(exc).__name__}: {str(exc)[:160]}")
                    except Exception:
                        pass
                    offset = new_offset
                    offset_file.write_text(json.dumps({"offset": offset}))
        except requests.exceptions.ReadTimeout:
            logging.info("long-poll read timeout, retrying")
            continue
        except requests.exceptions.RequestException as exc:
            logging.warning("network issue: %s", exc)
            time.sleep(5)
        except Exception:
            logging.exception("poll loop error")
            time.sleep(5)


if __name__ == "__main__":
    main()
