"""Stew Media: image generation and OCR, served from our own domain.

Images are generated, then stored in our bucket so callers only ever see a Stew URL.
OCR runs on a vision model through the same gateway key as the chat models.
"""
import base64, hashlib, io, json, time, urllib.parse
import httpx
from . import config

POLL = "https://image.pollinations.ai/prompt/"

SIZES = {"square": (1024, 1024), "portrait": (832, 1216), "landscape": (1216, 832), "wide": (1344, 768)}


def _clean(prompt: str) -> str:
    p = " ".join((prompt or "").split())
    if len(p) < 3:
        raise ValueError("Describe the image you want in a few words")
    return p[:900]


async def generate(prompt: str, size: str = "square", seed: int | None = None) -> dict:
    p = _clean(prompt)
    w, h = SIZES.get(size, SIZES["square"])
    seed = int(seed if seed is not None else time.time()) % 1_000_000
    url = f"{POLL}{urllib.parse.quote(p)}?width={w}&height={h}&seed={seed}&nologo=true&model=flux"
    async with httpx.AsyncClient(timeout=120, follow_redirects=True) as c:
        r = await c.get(url)
    if r.status_code != 200 or not r.content:
        raise ValueError(f"Image engine answered {r.status_code}")
    if len(r.content) < 2000:
        raise ValueError("Image engine returned an empty image")
    return {"bytes": r.content, "prompt": p, "width": w, "height": h, "seed": seed,
            "content_type": r.headers.get("content-type", "image/jpeg")}


OCR_PROMPT = ("Extract every piece of text from this image exactly as it appears. "
              "Keep line breaks. If it is a table, render it as plain text columns. "
              "If there is no text, say 'No text found'. Do not describe the picture.")


GROQ_VISION = []
OPENROUTER_VISION = ["meta-llama/llama-4-maverick", "meta-llama/llama-4-scout",
                     "mistralai/pixtral-large-2502", "deepseek/deepseek-v4-flash-vision-exp"]


async def ocr(image_url: str = "", image_b64: str = "", model: str = "") -> dict:
    if not image_url and not image_b64:
        raise ValueError("Send image_url or image_b64")
    if image_b64 and not image_b64.startswith("data:"):
        image_b64 = "data:image/jpeg;base64," + image_b64
    src = image_url or image_b64
    msgs = [{"role": "user", "content": [
        {"type": "text", "text": OCR_PROMPT},
        {"type": "image_url", "image_url": {"url": src}}]}]
    lanes = [("https://api.groq.com/openai/v1", config.GROQ_KEY, GROQ_VISION)]
    if config.OPENROUTER_KEY:
        lanes.append(("https://openrouter.ai/api/v1", config.OPENROUTER_KEY, OPENROUTER_VISION))
    tried, last = [], "no vision lane configured"
    async with httpx.AsyncClient(timeout=90) as c:
        for base, key, models in lanes:
            if not key:
                continue
            for m in ([model] if model else models):
                for cap in (700, 250):
                    body = {"model": m, "temperature": 0, "max_tokens": cap, "messages": msgs}
                    r = await c.post(f"{base}/chat/completions",
                                     headers={"Authorization": f"Bearer {key}"}, json=body)
                    if r.status_code != 402:
                        break
                if r.status_code == 200:
                    d = r.json()
                    return {"text": d["choices"][0]["message"]["content"], "model": m}
                tried.append(f"{m}:{r.status_code}")
                last = r.text[:120]
    raise ValueError(f"No vision model answered ({', '.join(tried)}). {last}")
