"""Stew Vision endpoints: OCR and image understanding inside Stew AI.

Everything here is metered in pages, because that is what a caller is buying.
A page is one image, or one page of a PDF.
"""
import base64
import time

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from . import auth, db, plans, vision

router = APIRouter()


def _month() -> str:
    return time.strftime("%Y-%m")


def used_pages(aid: str) -> int:
    row = db.one("SELECT COALESCE(SUM(units),0) n FROM usage "
                 "WHERE account_id=? AND service='vision' AND day LIKE ?",
                 [aid, _month() + "%"])
    return int(row["n"] or 0)


def _quota(a: dict) -> dict:
    limit = int(plans.limits(a["plan"]).get("vision_pages_month", 500))
    used = used_pages(a["aid"])
    return {"plan": a["plan"], "pages_month": limit, "pages_used": used,
            "pages_left": max(0, limit - used)}


def _charge(a: dict, pages: int = 1) -> dict:
    q = _quota(a)
    if q["pages_left"] < pages:
        raise HTTPException(
            429,
            f"Vision allowance used: {q['pages_used']} of {q['pages_month']} pages this month on the "
            f"{a['plan']} plan. Upgrade, or wait for the month to reset.")
    auth.meter(a["aid"], "vision", float(pages))
    q["pages_used"] += pages
    q["pages_left"] = max(0, q["pages_left"] - pages)
    return q


def _result(out: dict, a: dict, extra: dict | None = None) -> dict:
    body = {"result": out, "summary": vision.summary(out), "quota": _quota(a)}
    if extra:
        body.update(extra)
    return body


# ───────────────────────────── status and quota
@router.get("/v1/vision/status")
async def vision_status(a=Depends(auth.require("ai"))):
    st = await vision.status()
    return {"worker": st, "quota": _quota(a),
            "engines": st.get("engines", []),
            "modes": ["ocr", "tables", "codes", "pdf", "describe", "extract"],
            "note": ("The OCR worker runs PaddleOCR on our own hardware. When it is offline, "
                     "Stew Vision answers with a vision model and marks the result degraded.")}


@router.get("/v1/vision/quota")
async def vision_quota(a=Depends(auth.require("ai"))):
    return _quota(a)


# ───────────────────────────── OCR
class ReadIn(BaseModel):
    image_url: str = ""
    image_b64: str = ""
    lang: str = "en"
    engine: str = "auto"
    preprocess: str = "auto"


@router.post("/v1/vision/read")
async def vision_read(b: ReadIn, a=Depends(auth.require("ai"))):
    """OCR from a URL or base64. The easiest path for a backend or an agent."""
    if not b.image_url and not b.image_b64:
        raise HTTPException(400, "Send image_url or image_b64")
    _charge(a, 1)
    try:
        if b.image_url:
            out = await vision.read_url(b.image_url, b.lang, b.engine, b.preprocess)
        else:
            out = await vision.read("image", vision._b64_to_bytes(b.image_b64),
                                    b.lang, b.engine, b.preprocess)
    except Exception as e:
        raise HTTPException(400, str(e))
    return _result(out, a)


@router.post("/v1/vision/ocr")
async def vision_ocr(file: UploadFile = File(...), lang: str = Form("en"),
                     engine: str = Form("auto"), preprocess: str = Form("auto"),
                     a=Depends(auth.require("ai"))):
    data = await file.read()
    if not data:
        raise HTTPException(400, "Empty upload")
    _charge(a, 1)
    try:
        out = await vision.read(file.filename or "upload", data, lang, engine, preprocess)
    except Exception as e:
        raise HTTPException(400, str(e))
    return _result(out, a)


@router.post("/v1/vision/codes")
async def vision_codes(file: UploadFile = File(...), a=Depends(auth.require("ai"))):
    data = await file.read()
    _charge(a, 1)
    try:
        return {"codes": await vision.codes(file.filename or "upload", data), "quota": _quota(a)}
    except Exception as e:
        raise HTTPException(400, str(e))


class CodesIn(BaseModel):
    image_url: str = ""


@router.post("/v1/vision/codes-url")
async def vision_codes_url(b: CodesIn, a=Depends(auth.require("ai"))):
    if not b.image_url:
        raise HTTPException(400, "Send image_url")
    _charge(a, 1)
    try:
        return {"codes": await vision.codes_url(b.image_url), "quota": _quota(a)}
    except Exception as e:
        raise HTTPException(400, str(e))


@router.post("/v1/vision/pdf")
async def vision_pdf(file: UploadFile = File(...), lang: str = Form("en"),
                     engine: str = Form("auto"), a=Depends(auth.require("ai"))):
    data = await file.read()
    if not data:
        raise HTTPException(400, "Empty upload")
    try:
        out = await vision.pdf(file.filename or "document.pdf", data, lang, engine)
    except Exception as e:
        raise HTTPException(400, str(e))
    _charge(a, max(1, int(out.get("page_count") or 1)))
    return {"result": out, "quota": _quota(a),
            "summary": {"pages": out.get("page_count"), "characters": len(out.get("text") or "")}}


@router.post("/v1/vision/annotate")
async def vision_annotate(file: UploadFile = File(...), lang: str = Form("en"),
                          engine: str = Form("auto"), a=Depends(auth.require("ai"))):
    """The image with every detected word boxed, green for confident and red for unsure."""
    data = await file.read()
    _charge(a, 1)
    try:
        png = await vision.annotate(file.filename or "upload", data, lang, engine)
    except Exception as e:
        raise HTTPException(400, str(e))
    return Response(content=png, media_type="image/png")


# ───────────────────────────── understanding
class DescribeIn(BaseModel):
    image_url: str = ""
    image_b64: str = ""
    question: str = ""
    model: str = ""


@router.post("/v1/vision/describe")
async def vision_describe(b: DescribeIn, a=Depends(auth.require("ai"))):
    _charge(a, 1)
    try:
        out = await vision.describe(b.image_url, b.image_b64, b.question, b.model)
    except Exception as e:
        raise HTTPException(400, str(e))
    return {**out, "quota": _quota(a)}


class ExtractIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    text: str = ""
    image_url: str = ""
    image_b64: str = ""
    json_schema: dict = Field(default_factory=dict, alias="schema")
    instruction: str = ""
    lang: str = "en"


@router.post("/v1/vision/extract")
async def vision_extract(b: ExtractIn, a=Depends(auth.require("ai"))):
    """OCR then structured JSON, in one call. Give it a schema and it fills it."""
    text = b.text
    ocr = None
    pages = 1
    if not text:
        if not b.image_url and not b.image_b64:
            raise HTTPException(400, "Send text, image_url or image_b64")
        _charge(a, 1)
        try:
            if b.image_url:
                ocr = await vision.read_url(b.image_url, b.lang)
            else:
                ocr = await vision.read("image", vision._b64_to_bytes(b.image_b64), b.lang)
        except Exception as e:
            raise HTTPException(400, str(e))
        text = ocr.get("text") or ""
        pages = 0
    if pages:
        _charge(a, 1)
    try:
        out = await vision.extract(text, b.json_schema or None, b.instruction)
    except Exception as e:
        raise HTTPException(400, str(e))
    body = {"extraction": out, "quota": _quota(a)}
    if ocr:
        body["ocr"] = {"engine": ocr.get("engine"), "degraded": ocr.get("degraded"),
                       "mean_confidence": ocr.get("mean_confidence"),
                       "line_count": ocr.get("line_count"), "text": text}
    return body


class UnderstandIn(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    image_url: str = ""
    image_b64: str = ""
    question: str = ""
    lang: str = "en"
    json_schema: dict = Field(default_factory=dict, alias="schema")


@router.post("/v1/vision/understand")
async def vision_understand(b: UnderstandIn, a=Depends(auth.require("ai"))):
    """The full pipeline: read the words, look at the picture, answer the question."""
    if not b.image_url and not b.image_b64:
        raise HTTPException(400, "Send image_url or image_b64")
    _charge(a, 1)
    ocr, look, extracted = None, None, None
    try:
        ocr = (await vision.read_url(b.image_url, b.lang) if b.image_url
               else await vision.read("image", vision._b64_to_bytes(b.image_b64), b.lang))
    except Exception as e:
        ocr = {"engine": "none", "text": "", "lines": [], "line_count": 0,
               "mean_confidence": 0, "degraded": False, "error": str(e)}
    src_url, src_b64 = b.image_url, b.image_b64
    if not src_url and src_b64 and not src_b64.startswith("data:"):
        src_b64 = "data:image/jpeg;base64," + src_b64
    try:
        look = await vision.describe(src_url, src_b64, b.question)
    except Exception as e:
        look = {"error": str(e), "text": ""}
    if b.json_schema and (ocr.get("text") or "").strip():
        try:
            extracted = await vision.extract(ocr["text"], b.json_schema, b.question)
        except Exception as e:
            extracted = {"error": str(e), "json": None}
    return {"ocr": {"text": ocr.get("text"), "lines": ocr.get("lines"),
                    "table": ocr.get("table"), "markdown": ocr.get("markdown"),
                    "engine": ocr.get("engine"), "degraded": ocr.get("degraded"),
                    "mean_confidence": ocr.get("mean_confidence")},
            "summary": vision.summary(ocr), "answer": look, "extraction": extracted,
            "quota": _quota(a)}


# ───────────────────────────── backwards compatibility
class LegacyOcrIn(BaseModel):
    image_url: str = ""
    image_b64: str = ""


@router.post("/v1/ocr/read")
async def legacy_ocr(b: LegacyOcrIn, a=Depends(auth.require("ai"))):
    """The old /v1/ocr shape, now backed by real OCR."""
    if not b.image_url and not b.image_b64:
        raise HTTPException(400, "Send image_url or image_b64")
    _charge(a, 1)
    try:
        out = (await vision.read_url(b.image_url) if b.image_url
               else await vision.read("image", vision._b64_to_bytes(b.image_b64)))
    except Exception as e:
        raise HTTPException(400, str(e))
    return {"text": out.get("text", ""), "engine": out.get("engine"),
            "degraded": out.get("degraded"), "lines": out.get("lines", []),
            "mean_confidence": out.get("mean_confidence"), "quota": _quota(a)}
