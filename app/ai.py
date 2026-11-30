"""Stew AI: one OpenAI-compatible endpoint, routed across Groq models with fallback."""
import httpx, time
from . import config

GROQ = "https://api.groq.com/openai/v1"
# Stew model aliases. Callers never need to know the provider model id.
ALIASES = {
    "stew-fast":  ["qwen/qwen3.8-27b", "openai/gpt-oss-20b"],
    "stew-smart": ["openai/gpt-oss-120b", "qwen/qwen3.8-27b"],
    "stew-auto":  ["qwen/qwen3.8-27b", "openai/gpt-oss-120b", "openai/gpt-oss-20b"],
}
MODELS = [{"id": k, "object": "model", "owned_by": "stew"} for k in ALIASES] + \
         [{"id": "stew-whisper", "object": "model", "owned_by": "stew"}]

def _chain(model: str) -> list[str]:
    if model in ALIASES: return ALIASES[model]
    return [model] + ALIASES["stew-auto"]

async def chat(body: dict) -> dict:
    chain = _chain(body.get("model", "stew-auto"))
    payload = {k: v for k, v in body.items() if k not in ("model", "stream")}
    last = "no model answered"
    async with httpx.AsyncClient(timeout=60) as c:
        for m in chain:
            try:
                r = await c.post(f"{GROQ}/chat/completions",
                                 headers={"Authorization": f"Bearer {config.GROQ_KEY}"},
                                 json={**payload, "model": m})
                if r.status_code == 200:
                    d = r.json(); d["model"] = body.get("model", "stew-auto"); d["x_stew_routed"] = m
                    return d
                last = f"{m}: {r.status_code} {r.text[:120]}"
            except Exception as e:
                last = f"{m}: {e}"
    raise RuntimeError(last)

async def stream(body: dict):
    chain = _chain(body.get("model", "stew-auto"))
    payload = {k: v for k, v in body.items() if k not in ("model", "stream")}
    async with httpx.AsyncClient(timeout=None) as c:
        for m in chain:
            try:
                async with c.stream("POST", f"{GROQ}/chat/completions",
                                    headers={"Authorization": f"Bearer {config.GROQ_KEY}"},
                                    json={**payload, "model": m, "stream": True}) as r:
                    if r.status_code != 200:
                        continue
                    async for line in r.aiter_lines():
                        if line: yield line + "\n\n"
                    return
            except Exception:
                continue
    yield 'data: {"error":"no model answered"}\n\n'

async def transcribe(name: str, data: bytes) -> dict:
    async with httpx.AsyncClient(timeout=120) as c:
        r = await c.post(f"{GROQ}/audio/transcriptions",
                         headers={"Authorization": f"Bearer {config.GROQ_KEY}"},
                         data={"model": "whisper-large-v3-turbo"},
                         files={"file": (name, data)})
        r.raise_for_status(); return r.json()

async def embed(texts: list[str]) -> list[list[float]]:
    """Dependency-free hashed bag-of-words embedding: runs in-process, no GPU, no extra bill.
    Good for keyword-flavoured semantic recall; swap for a real model provider later."""
    import hashlib, math, re
    dim = 256
    out = []
    for t in texts:
        v = [0.0] * dim
        for w in re.findall(r"[a-z0-9]+", t.lower()):
            h = int(hashlib.md5(w.encode()).hexdigest(), 16)
            v[h % dim] += 1.0 if (h >> 8) & 1 else -1.0
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        out.append([round(x / n, 5) for x in v])
    return out
