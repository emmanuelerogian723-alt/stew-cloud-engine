"""Stew AI: one OpenAI-compatible endpoint, routed across Groq models with fallback."""
import httpx, time, re, os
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

HALLUCINATIONS = {"thank you.", "thank you", "thanks for watching!", "thanks for watching.", "you"}


def _is_silent(data: bytes) -> bool:
    """Measure loudness with ffmpeg when it is available. Silence must not become text."""
    import shutil, subprocess, tempfile
    if not shutil.which("ffmpeg"):
        return False
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(data); path = f.name
    try:
        out = subprocess.run(["ffmpeg", "-hide_banner", "-i", path, "-af", "volumedetect", "-f", "null", "-"],
                             capture_output=True, text=True, timeout=25).stderr
        m = re.search(r"mean_volume:\s*(-?\d+(?:\.\d+)?) dB", out)
        return bool(m) and float(m.group(1)) < -50.0
    except Exception:
        return False
    finally:
        try: os.unlink(path)
        except OSError: pass


async def transcribe(name: str, data: bytes) -> dict:
    if _is_silent(data):
        return {"text": "", "silent": True}
    async with httpx.AsyncClient(timeout=120) as c:
        r = await c.post(f"{GROQ}/audio/transcriptions",
                         headers={"Authorization": f"Bearer {config.GROQ_KEY}"},
                         data={"model": "whisper-large-v3-turbo"},
                         files={"file": (name, data)})
        r.raise_for_status(); d = r.json()
        if (d.get("text") or "").strip().lower() in HALLUCINATIONS:
            d["text"] = ""; d["silent"] = True
        return d

async def embed(texts: list[str]) -> list[list[float]]:
    """Real sentence embeddings (all-MiniLM-L6-v2 via ONNX), 384 dims, normalised."""
    import asyncio
    from . import embedder
    return await asyncio.to_thread(embedder.encode, texts)


