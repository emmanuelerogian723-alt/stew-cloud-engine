"""Stew Vision: OCR and image understanding that your own models can call.

Two lanes, and the response always says which one answered.

  worker   real PP-OCR models on our own hardware. Returns per-line boxes and
           confidence, row grouping, a table reconstruction and a page count.
  model    a vision language model, used only when the worker is unreachable.
           It returns prose with no boxes and no confidence, so the result is
           marked `degraded: true` and `engine: "vision-model"`. Nobody should
           mistake a guess for a measurement.

Nothing here invents text. An empty page comes back empty.
"""
import base64
import json
import time

import httpx

from . import config, media, network

DEGRADED_NOTE = ("The OCR worker was unreachable, so a vision model read the image instead. "
                 "There are no word boxes or confidence scores, and a model can misread small text.")


class WorkerDown(RuntimeError):
    """The OCR worker did not answer, so a weaker lane has to."""


# ───────────────────────────── worker transport
def configured() -> bool:
    return bool((config.VISION_URL or "").strip())


def _headers() -> dict:
    return {"X-Vision-Token": config.VISION_TOKEN} if config.VISION_TOKEN else {}


def _url(path: str) -> str:
    return config.VISION_URL.rstrip("/") + path


async def _get(path: str, timeout: float = 20) -> dict:
    async with httpx.AsyncClient(timeout=timeout) as c:
        r = await c.get(_url(path), headers=_headers())
    if r.status_code >= 400:
        raise WorkerDown(f"worker answered {r.status_code}: {r.text[:160]}")
    return r.json()


async def _post(path: str, files=None, data=None, timeout: float = 150, raw: bool = False):
    async with httpx.AsyncClient(timeout=timeout) as c:
        r = await c.post(_url(path), files=files, data=data, headers=_headers())
    if r.status_code >= 400:
        raise WorkerDown(f"worker answered {r.status_code}: {r.text[:200]}")
    return r.content if raw else r.json()


async def status() -> dict:
    """Is the worker up, and which engines does it actually have loaded?"""
    if not configured():
        return {"online": False, "worker": "not configured", "engines": [],
                "note": "Set STEW_VISION_URL and STEW_VISION_TOKEN on the engine to enable the OCR worker.",
                "fallback": "vision-model"}
    t0 = time.time()
    try:
        h = await _get("/health", timeout=15)
        return {"online": True, "worker": h.get("version", "stew-vision"),
                "engines": h.get("engines", []), "loaded": h.get("loaded", []),
                "uptime_s": h.get("uptime_s"), "ms": int((time.time() - t0) * 1000),
                "fallback": "vision-model"}
    except Exception as e:
        return {"online": False, "worker": "unreachable", "engines": [],
                "error": str(e)[:200], "ms": int((time.time() - t0) * 1000),
                "fallback": "vision-model"}


# ───────────────────────────── image sources
async def fetch_bytes(url: str, limit: int = 12_000_000) -> bytes:
    """Download a remote image through the same SSRF guard as Stew Network."""
    await __import__("asyncio").to_thread(network._check, url)
    async with httpx.AsyncClient(timeout=25, follow_redirects=True, max_redirects=3) as c:
        async with c.stream("GET", url) as r:
            if r.status_code >= 400:
                raise ValueError(f"That URL answered {r.status_code}")
            ctype = (r.headers.get("content-type") or "").lower()
            if ctype and not (ctype.startswith("image/") or ctype == "application/pdf"):
                raise ValueError(f"That URL is {ctype}, not an image")
            buf = bytearray()
            async for chunk in r.aiter_bytes():
                buf.extend(chunk)
                if len(buf) > limit:
                    raise ValueError("That image is larger than 12 MB")
    if not buf:
        raise ValueError("That URL returned nothing")
    return bytes(buf)


def _b64_to_bytes(b64: str) -> bytes:
    if b64.startswith("data:"):
        b64 = b64.split(",", 1)[-1]
    return base64.b64decode(b64)


# ───────────────────────────── OCR
def _empty(name: str = "photo") -> dict:
    return {"engine": "none", "degraded": False, "language": "", "text": "", "lines": [],
            "rows": [], "table": {"is_table": False}, "markdown": "", "line_count": 0,
            "mean_confidence": 0.0, "low_confidence": 0, "source": name}


async def read(name: str, data: bytes, lang: str = "en", engine: str = "auto",
               preprocess: str = "auto") -> dict:
    """OCR a single image. Worker first, model only if the worker is down."""
    if configured():
        try:
            out = await _post("/ocr", files={"file": (name or "image", data)},
                              data={"lang": lang, "engine": engine, "preprocess": preprocess})
            out["degraded"] = False
            out["source"] = name
            out["markdown"] = out.get("markdown") or out.get("text", "")
            return out
        except WorkerDown as e:
            return await _read_with_model(name, data, e)
    return await _read_with_model(name, data, WorkerDown("no worker configured"))


async def _read_with_model(name: str, data: bytes, err: Exception) -> dict:
    """The fallback lane. Clearly labelled, never dressed up as OCR."""
    src = "data:image/jpeg;base64," + base64.b64encode(data).decode()
    try:
        out = await media.ocr(image_b64=src)
    except Exception as e:
        raise RuntimeError(f"No OCR engine could read that image ({err}); model lane: {e}")
    text = (out.get("text") or "").strip()
    res = _empty(name)
    res.update({"engine": "vision-model", "degraded": True, "note": DEGRADED_NOTE,
                "text": text, "markdown": text, "model": out.get("model", ""),
                "line_count": len([l for l in text.splitlines() if l.strip()]),
                "rows": [[l] for l in text.splitlines() if l.strip()]})
    return res


async def read_url(url: str, lang: str = "en", engine: str = "auto",
                   preprocess: str = "auto") -> dict:
    data = await fetch_bytes(url)
    return await read(url.rsplit("/", 1)[-1] or "image", data, lang, engine, preprocess)


async def codes(name: str, data: bytes) -> dict:
    if not configured():
        raise RuntimeError("QR and barcode reading needs the OCR worker, which is not configured.")
    out = await _post("/codes", files={"file": (name or "image", data)})
    out["degraded"] = False
    return out


async def codes_url(url: str) -> dict:
    return await codes(url.rsplit("/", 1)[-1] or "image", await fetch_bytes(url))


async def pdf(name: str, data: bytes, lang: str = "en", engine: str = "auto") -> dict:
    if not configured():
        raise RuntimeError("PDF OCR needs the OCR worker, which is not configured.")
    out = await _post("/pdf", files={"file": (name or "document.pdf", data)},
                      data={"lang": lang, "engine": engine}, timeout=300)
    out["degraded"] = False
    return out


async def annotate(name: str, data: bytes, lang: str = "en", engine: str = "auto") -> bytes:
    if not configured():
        raise RuntimeError("The annotated overlay needs the OCR worker, which is not configured.")
    return await _post("/annotate", files={"file": (name or "image", data)},
                       data={"lang": lang, "engine": engine}, raw=True)


# ───────────────────────────── understanding
VISION_LANES = [
    ("https://api.groq.com/openai/v1", "GROQ_KEY", []),
    ("https://openrouter.ai/api/v1", "OPENROUTER_KEY", media.OPENROUTER_VISION),
]

DESCRIBE_PROMPT = (
    "Describe this image for a developer who cannot see it. Say what it is, the main objects, "
    "any visible text (quote it exactly), the layout, and anything unusual. Be concrete and short."
)


async def describe(image_url: str = "", image_b64: str = "", question: str = "",
                   model: str = "") -> dict:
    """Ask a vision model about an image. This is understanding, not OCR."""
    if not image_url and not image_b64:
        raise ValueError("Send image_url or image_b64")
    if image_b64 and not image_b64.startswith("data:"):
        image_b64 = "data:image/jpeg;base64," + image_b64
    src = image_url or image_b64
    prompt = (question or DESCRIBE_PROMPT).strip()
    msgs = [{"role": "user", "content": [{"type": "text", "text": prompt},
                                         {"type": "image_url", "image_url": {"url": src}}]}]
    tried = []
    async with httpx.AsyncClient(timeout=90) as c:
        for base, keyname, models in VISION_LANES:
            key = getattr(config, keyname, "")
            if not key:
                continue
            for m in ([model] if model else models):
                r = await c.post(f"{base}/chat/completions",
                                 headers={"Authorization": f"Bearer {key}"},
                                 json={"model": m, "temperature": 0.1, "max_tokens": 700, "messages": msgs})
                if r.status_code == 200:
                    d = r.json()
                    return {"text": (d["choices"][0]["message"]["content"] or "").strip(),
                            "model": m, "question": prompt}
                tried.append(f"{m}:{r.status_code}")
    raise RuntimeError("No vision model answered" + (f" ({', '.join(tried)})" if tried else ""))


EXTRACT_PROMPT = (
    "You convert OCR text into structured JSON. Use only what the text says. "
    "If a field is missing, use null. Never invent values. Return JSON only, no prose, no code fences."
)


async def extract(text: str, schema: dict | None = None, instruction: str = "") -> dict:
    """Turn OCR text into JSON that a program can use, using the chat lane."""
    from . import ai
    if not (text or "").strip():
        raise ValueError("There is no text to extract from")
    want = json.dumps(schema, ensure_ascii=False) if schema else "{}"
    user = (f"{instruction or 'Extract the key fields from this document.'}\n"
            f"Return JSON matching this schema: {want}\n\nOCR text:\n{text[:12000]}")
    out = await ai.chat({"model": "stew-fast", "temperature": 0,
                         "messages": [{"role": "system", "content": EXTRACT_PROMPT},
                                      {"role": "user", "content": user}]})
    raw = (out["choices"][0]["message"].get("content") or "").strip()
    clean = raw.strip("`")
    if clean.lower().startswith("json"):
        clean = clean[4:]
    try:
        return {"json": json.loads(clean), "raw": raw, "model": out.get("x_stew_routed", "")}
    except Exception:
        return {"json": None, "raw": raw, "model": out.get("x_stew_routed", ""),
                "note": "The model did not return valid JSON. The raw reply is in `raw`."}


# ───────────────────────────── reporting
def confidence_band(mean: float, lines: int) -> str:
    if lines == 0:
        return "empty"
    if mean >= 0.9:
        return "high"
    if mean >= 0.75:
        return "fair"
    return "low"


def summary(out: dict) -> dict:
    """The one-line verdict a caller can branch on."""
    lines = out.get("line_count", 0)
    mean = out.get("mean_confidence", 0) or 0
    return {"engine": out.get("engine"), "degraded": bool(out.get("degraded")),
            "lines": lines, "characters": len(out.get("text") or ""),
            "mean_confidence": mean, "confidence": confidence_band(mean, lines),
            "table": bool((out.get("table") or {}).get("is_table")),
            "needs_review": bool(out.get("degraded")) or mean < 0.75 or (out.get("low_confidence") or 0) > 0}
