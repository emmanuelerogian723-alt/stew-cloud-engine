"""Stew Vision worker: real OCR on our own hardware.

PaddleOCR (PP-OCR) is the primary engine. RapidOCR runs the same PP-OCR models
through ONNX and is used when PaddlePaddle is not installed. Tesseract is the last
resort. Every line comes back with its box and confidence, so a caller can tell a
clean scan from a bad photo instead of trusting a model's prose.

Nothing here invents text. If an engine finds nothing, the result says so.
"""
import base64
import io
import os
import re
import time
import zipfile

import cv2
import numpy as np
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.responses import JSONResponse, Response
from PIL import Image, ImageOps

VERSION = "stew-vision/1.0"
TOKEN = (os.environ.get("VISION_TOKEN") or "").strip()
MAX_SIDE = int(os.environ.get("VISION_MAX_SIDE", "2600"))
STARTED = int(time.time())

app = FastAPI(title="Stew Vision", version=VERSION)

_models = {}
_loaded = {}


# ───────────────────────────── engines
def _paddle(lang: str):
    from paddleocr import PaddleOCR  # heavy import, only once
    key = "paddle:" + lang
    if key not in _models:
        _models[key] = PaddleOCR(use_angle_cls=True, lang=lang, show_log=False)
        _loaded["paddle"] = True
    return _models[key]


def _rapid(lang: str):
    from rapidocr_onnxruntime import RapidOCR
    key = "rapid:" + lang
    if key not in _models:
        _models[key] = RapidOCR()
        _loaded["rapid"] = True
    return _models[key]


def _tess(img: np.ndarray, lang: str):
    import pytesseract
    from pytesseract import Output
    d = pytesseract.image_to_data(img, lang=lang, output_type=Output.DICT)
    lines, cur, last = [], [], None
    for i, txt in enumerate(d["text"]):
        if not (txt or "").strip():
            continue
        key = (d["block_num"][i], d["par_num"][i], d["line_num"][i])
        x, y, w, h = d["left"][i], d["top"][i], d["width"][i], d["height"][i]
        item = {"text": txt, "confidence": max(0.0, float(d["conf"][i]) / 100.0),
                "box": [[x, y], [x + w, y], [x + w, y + h], [x, y + h]]}
        if key != last and cur:
            lines.append(_merge(cur)); cur = []
        last = key
        cur.append(item)
    if cur:
        lines.append(_merge(cur))
    _loaded["tesseract"] = True
    return lines


def _merge(items):
    text = " ".join(i["text"] for i in items)
    conf = sum(i["confidence"] for i in items) / len(items)
    xs = [p[0] for i in items for p in i["box"]]
    ys = [p[1] for i in items for p in i["box"]]
    return {"text": text, "confidence": round(conf, 4),
            "box": [[min(xs), min(ys)], [max(xs), min(ys)], [max(xs), max(ys)], [min(xs), max(ys)]]}


def _run_paddle(img: np.ndarray, lang: str):
    ocr = _paddle(lang)
    if hasattr(ocr, "predict"):                      # PaddleOCR 3.x
        out = ocr.predict(img)
        lines = []
        for page in out or []:
            texts = page.get("rec_texts") or []
            scores = page.get("rec_scores") or []
            boxes = page.get("rec_polys") or page.get("dt_polys") or []
            for t, s, b in zip(texts, scores, boxes):
                lines.append({"text": str(t), "confidence": round(float(s), 4),
                              "box": [[float(p[0]), float(p[1])] for p in b]})
        return lines
    res = ocr.ocr(img, cls=True)                      # PaddleOCR 2.x
    lines = []
    for page in res or []:
        for entry in page or []:
            box, (text, score) = entry[0], entry[1]
            lines.append({"text": text, "confidence": round(float(score), 4),
                          "box": [[float(p[0]), float(p[1])] for p in box]})
    return lines


def _run_rapid(img: np.ndarray, lang: str):
    res, _ = _rapid(lang)(img)
    lines = []
    for box, text, score in (res or []):
        lines.append({"text": str(text), "confidence": round(float(score), 4),
                      "box": [[float(p[0]), float(p[1])] for p in box]})
    return lines


ENGINES = {
    "paddle": _run_paddle,
    "rapid": _run_rapid,
    "tesseract": _tess,
}


def available() -> list:
    have = []
    for name, mod in (("paddle", "paddleocr"), ("rapid", "rapidocr_onnxruntime"), ("tesseract", "pytesseract")):
        try:
            __import__(mod)
            have.append(name)
        except Exception:
            pass
    return have


# ───────────────────────────── image handling
def _load(data: bytes) -> np.ndarray:
    img = Image.open(io.BytesIO(data))
    img = ImageOps.exif_transpose(img)
    if img.mode not in ("RGB", "L"):
        img = img.convert("RGB")
    w, h = img.size
    if max(w, h) > MAX_SIDE:
        scale = MAX_SIDE / max(w, h)
        img = img.resize((int(w * scale), int(h * scale)), Image.LANCZOS)
    return cv2.cvtColor(np.array(img), cv2.COLOR_RGB2BGR)


def _prep(img: np.ndarray, mode: str):
    """Deskew and clean a photo. A scanned page needs none of this."""
    if mode == "none":
        return img, {}
    notes = {}
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    # deskew by the dominant text angle
    coords = np.column_stack(np.where(gray < 200))
    angle = 0.0
    if coords.size:
        (_, _), (w, h), a = cv2.minAreaRect(coords.astype(np.float32))
        angle = a if a > -45 else a + 90
    if 0.4 < abs(angle) < 15:
        m = cv2.getRotationMatrix2D((gray.shape[1] / 2, gray.shape[0] / 2), angle, 1.0)
        img = cv2.warpAffine(img, m, (gray.shape[1], gray.shape[0]),
                             flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE)
        notes["deskew_deg"] = round(float(angle), 2)
    if mode == "photo":
        lab = cv2.cvtColor(img, cv2.COLOR_BGR2LAB)
        l, a, b = cv2.split(lab)
        l = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(l)
        img = cv2.cvtColor(cv2.merge([l, a, b]), cv2.COLOR_LAB2BGR)
        notes["clahe"] = True
    return img, notes


def _decode(src: str) -> bytes:
    if src.startswith("data:"):
        src = src.split(",", 1)[-1]
    return base64.b64decode(src)


# ───────────────────────────── layout: rows, blocks, table guess
def _rows(lines: list) -> list:
    """Group lines into reading-order rows using vertical overlap."""
    if not lines:
        return []
    def cy(l):
        ys = [p[1] for p in l["box"]]
        return sum(ys) / len(ys)
    def hgt(l):
        ys = [p[1] for p in l["box"]]
        return max(ys) - min(ys)
    items = sorted(lines, key=lambda l: (cy(l), min(p[0] for p in l["box"])))
    rows, cur = [], [items[0]]
    for l in items[1:]:
        ref = cur[-1]
        if abs(cy(l) - cy(ref)) <= max(6, 0.6 * max(hgt(l), hgt(ref))):
            cur.append(l)
        else:
            rows.append(cur)
            cur = [l]
    rows.append(cur)
    return [sorted(r, key=lambda l: min(p[0] for p in l["box"])) for r in rows]


def _grid(rows: list) -> dict:
    """A table shows up as several rows with the same number of wide-spaced cells."""
    multi = [r for r in rows if len(r) >= 2]
    if len(multi) < 3:
        return {"is_table": False}
    counts = {}
    for r in multi:
        counts[len(r)] = counts.get(len(r), 0) + 1
    cols, freq = max(counts.items(), key=lambda kv: kv[1])
    if cols < 2 or freq < 3 or freq / len(multi) < 0.6:
        return {"is_table": False}
    table_rows = [r for r in multi if len(r) == cols]
    html = ["<table>"]
    for i, r in enumerate(table_rows):
        tag = "th" if i == 0 else "td"
        html.append("<tr>" + "".join(f"<{tag}>{_esc(c['text'])}</{tag}>" for c in r) + "</tr>")
    html.append("</table>")
    return {"is_table": True, "columns": cols, "rows": len(table_rows), "html": "".join(html)}


def _esc(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _markdown(lines: list, rows: list, grid: dict) -> str:
    if grid.get("is_table"):
        return grid["html"]
    out = []
    for r in rows:
        out.append(" ".join(c["text"] for c in r))
    return "\n".join(out)


# ───────────────────────────── routes
def _auth(token: str):
    if TOKEN and (token or "") != TOKEN:
        raise HTTPException(401, "Bad vision token")


@app.get("/health")
def health():
    # Public on purpose: platform health checks cannot send a token, and this
    # endpoint reveals only the version and which engines loaded, never data.
    return {"ok": True, "version": VERSION, "engines": available(),
            "loaded": list(_loaded), "uptime_s": int(time.time()) - STARTED}


@app.get("/engines")
def engines(token: str = Header("", alias="X-Vision-Token")):
    _auth(token)
    return {"available": available(), "loaded": list(_loaded), "max_side": MAX_SIDE}


@app.post("/ocr")
async def ocr(file: UploadFile | None = File(None),
              image_b64: str = Form(""),
              lang: str = Form("en"),
              engine: str = Form("auto"),
              preprocess: str = Form("auto"),
              token: str = Header("", alias="X-Vision-Token")):
    _auth(token)
    t0 = time.time()
    if file is not None:
        data = await file.read()
    elif image_b64:
        data = _decode(image_b64)
    else:
        raise HTTPException(400, "Send a file or image_b64")
    if not data:
        raise HTTPException(400, "Empty image")
    try:
        img = _load(data)
    except Exception as e:
        raise HTTPException(400, f"Not an image this worker can read: {e}")

    mode = preprocess if preprocess in ("auto", "none", "photo") else "auto"
    img2, notes = _prep(img, mode)

    order = [engine] if engine in ENGINES else ["paddle", "rapid", "tesseract"]
    order = [e for e in order if e in available()] or ["tesseract"]
    used, lines, errors = None, [], []
    for name in order:
        try:
            lines = ENGINES[name](img2, lang) or []
        except Exception as e:
            errors.append(f"{name}: {type(e).__name__}: {e}")
            continue
        used = name
        if lines:
            break
    if used is None:
        raise HTTPException(500, "Every OCR engine failed: " + "; ".join(errors))

    lines = [l for l in lines if (l.get("text") or "").strip()]
    rows = _rows(lines)
    grid = _grid(rows)
    confs = [l["confidence"] for l in lines] or [0.0]
    return {"engine": used, "available": available(), "language": lang,
            "text": "\n".join(" ".join(c["text"] for c in r) for r in rows),
            "lines": lines, "rows": [[c["text"] for c in r] for r in rows],
            "line_count": len(lines), "table": grid,
            "markdown": _markdown(lines, rows, grid),
            "mean_confidence": round(sum(confs) / len(confs), 4),
            "low_confidence": sum(1 for c in confs if c < 0.6),
            "width": int(img.shape[1]), "height": int(img.shape[0]),
            "preprocess": notes, "ms": int((time.time() - t0) * 1000),
            "errors": errors}


@app.post("/codes")
async def codes(file: UploadFile | None = File(None),
                image_b64: str = Form(""),
                token: str = Header("", alias="X-Vision-Token")):
    """QR and barcode payloads. A camera photo usually needs both detectors."""
    _auth(token)
    data = await file.read() if file is not None else _decode(image_b64)
    if not data:
        raise HTTPException(400, "Send a file or image_b64")
    img = _load(data)
    found, seen = [], set()

    det = cv2.QRCodeDetector()
    try:
        ok, decoded, pts, _ = det.detectAndDecodeMulti(img)
        if ok:
            for text in decoded:
                if text and text not in seen:
                    seen.add(text)
                    found.append({"type": "qr", "data": text, "engine": "opencv"})
    except Exception:
        pass
    try:
        from pyzbar import pyzbar
        for sym in pyzbar.decode(img):
            text = sym.data.decode("utf-8", "replace")
            if text and text not in seen:
                seen.add(text)
                found.append({"type": sym.type.lower(), "data": text, "engine": "pyzbar",
                              "box": [sym.rect.left, sym.rect.top, sym.rect.width, sym.rect.height]})
    except Exception:
        pass
    return {"codes": found, "count": len(found)}


@app.post("/pdf")
async def pdf(file: UploadFile = File(...), lang: str = Form("en"), engine: str = Form("auto"),
              dpi: int = Form(200), token: str = Header("", alias="X-Vision-Token")):
    """Page-by-page OCR of a PDF. Text pages are read directly, scans go through OCR."""
    _auth(token)
    data = await file.read()
    try:
        import fitz  # PyMuPDF
    except Exception:
        raise HTTPException(500, "PDF support needs PyMuPDF on the worker")
    doc = fitz.open(stream=data, filetype="pdf")
    pages = []
    for i, page in enumerate(doc):
        native = page.get_text("text").strip()
        if len(native) > 40:
            pages.append({"page": i + 1, "source": "text-layer", "text": native, "lines": []})
            continue
        pix = page.get_pixmap(dpi=dpi)
        arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
        if pix.n == 4:
            arr = cv2.cvtColor(arr, cv2.COLOR_RGBA2BGR)
        elif pix.n == 3:
            arr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
        else:
            arr = cv2.cvtColor(arr, cv2.COLOR_GRAY2BGR)
        order = [engine] if engine in ENGINES else [e for e in ("paddle", "rapid", "tesseract") if e in available()]
        lines, used = [], None
        for name in order:
            try:
                lines = ENGINES[name](arr, lang) or []
            except Exception:
                continue
            used = name
            if lines:
                break
        rows = _rows([l for l in lines if l["text"].strip()])
        pages.append({"page": i + 1, "source": used or "none",
                      "text": "\n".join(" ".join(c["text"] for c in r) for r in rows),
                      "lines": lines, "rows": [[c["text"] for c in r] for r in rows]})
    return {"pages": pages, "page_count": len(pages),
            "text": "\n\n".join(p["text"] for p in pages)}


@app.post("/annotate")
async def annotate(file: UploadFile | None = File(None), image_b64: str = Form(""),
                   lang: str = Form("en"), engine: str = Form("auto"),
                   token: str = Header("", alias="X-Vision-Token")):
    """The same OCR, drawn back onto the image so a human can check it at a glance."""
    _auth(token)
    data = await file.read() if file is not None else _decode(image_b64)
    img = _load(data)
    order = [engine] if engine in ENGINES else [e for e in ("paddle", "rapid", "tesseract") if e in available()]
    lines = []
    for name in order:
        try:
            lines = ENGINES[name](img, lang) or []
        except Exception:
            continue
        if lines:
            break
    canvas = img.copy()
    for l in lines:
        pts = np.array(l["box"], dtype=np.int32)
        colour = (60, 200, 120) if l["confidence"] >= 0.8 else (60, 170, 255) if l["confidence"] >= 0.6 else (70, 70, 230)
        cv2.polylines(canvas, [pts], True, colour, 2)
    ok, buf = cv2.imencode(".png", canvas)
    return Response(content=buf.tobytes(), media_type="image/png",
                    headers={"X-Lines": str(len(lines))})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "9200")))
