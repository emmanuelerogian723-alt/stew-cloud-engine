"""Stew Runtime: an Ollama-compatible model server.

Ollama's useful shape is the model, not the weights: models are named model:tag, they
can be listed, inspected, created from a base with a system prompt and parameters,
pulled into memory and kept warm, and every reply reports timings in nanoseconds.

Stew Cloud keeps that shape and swaps the engine underneath. Models are served by the
providers this account can actually reach, so nothing is listed that cannot run. The
API is a drop-in for Ollama clients: point them at Stew with a Stew key.
"""
import asyncio, hashlib, json, time, uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from . import ai, auth, db

router = APIRouter(prefix="/api", tags=["ollama"])

# Real models this platform can serve, named the way Ollama names them.
BASE = {
    "gpt-oss-20b": {"backend": "openai/gpt-oss-20b", "family": "gpt-oss", "params": "20B"},
    "gpt-oss-120b": {"backend": "openai/gpt-oss-120b", "family": "gpt-oss", "params": "120B"},
    "qwen3": {"backend": "qwen/qwen3.8-27b", "family": "qwen3", "params": "27B"},
}
ALIASES = {"stew-auto": "qwen3", "stew-fast": "gpt-oss-20b", "stew-smart": "gpt-oss-120b"}

WARM: dict[str, float] = {}          # model -> last use, the keep_alive window
CACHE: dict[str, tuple[float, dict]] = {}
KEEP_ALIVE = 300.0
CACHE_TTL = 120.0
STARTED = time.time()


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS stew_models(name TEXT PRIMARY KEY, account_id TEXT, base TEXT,"
        " system TEXT, parameters TEXT, template TEXT, created_at INTEGER, updated_at INTEGER)",
    ):
        try:
            db.run(sql)
        except Exception:
            pass
init()


def _now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _split(name: str) -> tuple[str, str]:
    name = (name or "").strip()
    if ":" in name:
        base, tag = name.split(":", 1)
    else:
        base, tag = name, "latest"
    if "/" in base:                      # namespace/model:tag
        base = base.split("/")[-1]
    return base.lower(), (tag or "latest").lower()


def _custom(aid: str, base: str) -> dict | None:
    row = db.one("SELECT * FROM stew_models WHERE account_id=? AND name=?", [aid, base])
    if not row:
        return None
    try:
        row["parameters"] = json.loads(row.get("parameters") or "{}")
    except Exception:
        row["parameters"] = {}
    return row


def resolve(aid: str, name: str) -> dict:
    """Turn any accepted name into a runnable model, or say clearly why it cannot run."""
    base, tag = _split(name)
    base = ALIASES.get(base, base)
    custom = _custom(aid, base)
    if custom:
        return {"name": f"{base}:{tag}", "base": custom["base"], "system": custom.get("system") or "",
                "parameters": custom.get("parameters") or {}, "template": custom.get("template") or "",
                "custom": True}
    if base in BASE:
        return {"name": f"{base}:{tag}", "base": base, "system": "", "parameters": {}, "template": "",
                "custom": False}
    raise HTTPException(404, f"model '{name}' not found. GET /api/tags lists what this account can run.")


def details(base: str) -> dict:
    b = BASE.get(base, {})
    return {"format": "stew-runtime", "family": b.get("family", base), "families": [b.get("family", base)],
            "parameter_size": b.get("params", "unknown"), "quantization_level": "provider-hosted"}


def digest(base: str) -> str:
    return hashlib.sha256(("stew:" + base).encode()).hexdigest()[:16]


def catalog(aid: str) -> list[dict]:
    out = []
    for base, meta in BASE.items():
        out.append({"name": f"{base}:latest", "model": f"{base}:latest", "modified_at": _now(), "size": 0,
                    "digest": digest(base), "details": details(base)})
    for row in db.rows("SELECT name, base, updated_at FROM stew_models WHERE account_id=? ORDER BY name", [aid]):
        out.append({"name": row["name"] + ":latest", "model": row["name"] + ":latest",
                    "modified_at": datetime.fromtimestamp(row["updated_at"], timezone.utc).isoformat().replace("+00:00", "Z"),
                    "size": 0, "digest": digest(row["base"]), "details": details(row["base"])})
    return out


def _msgs(payload: dict, model: dict) -> list[dict]:
    msgs = list(payload.get("messages") or [])
    if not msgs and payload.get("prompt") is not None:
        msgs = [{"role": "user", "content": payload.get("prompt") or ""}]
    system = payload.get("system") or model.get("system") or ""
    if system and not (msgs and msgs[0].get("role") == "system"):
        msgs = [{"role": "system", "content": system}] + msgs
    return msgs


def _opts(payload: dict, model: dict) -> dict:
    o = dict(model.get("parameters") or {})
    o.update(payload.get("options") or {})
    out = {}
    if "temperature" in o: out["temperature"] = float(o["temperature"])
    if "num_predict" in o: out["max_tokens"] = int(o["num_predict"])
    if "top_p" in o: out["top_p"] = float(o["top_p"])
    if o.get("stop"): out["stop"] = o["stop"] if isinstance(o["stop"], list) else [o["stop"]]
    if payload.get("format") == "json":
        out["response_format"] = {"type": "json_object"}
    return out


# ── request plumbing ────────────────────────────────────────────
def _dep(request: Request):
    """Ollama clients send no auth, so Stew accepts a Stew key as a Bearer token."""
    return auth.current(request)


def _ns(sec: float) -> int:
    return int(sec * 1_000_000_000)


def _warm(model: str):
    WARM[model] = time.time()


def _loaded() -> list[dict]:
    now = time.time()
    for k in [k for k, v in WARM.items() if now - v > KEEP_ALIVE]:
        WARM.pop(k, None)
    return [{"name": k, "model": k, "size": 0, "digest": digest(_split(k)[0]),
             "expires_at": datetime.fromtimestamp(v + KEEP_ALIVE, timezone.utc).isoformat().replace("+00:00", "Z")}
            for k, v in WARM.items()]


def _cache_key(model: str, msgs: list, opts: dict) -> str:
    raw = json.dumps({"m": model, "msgs": msgs, "o": opts}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()


async def _complete(aid: str, payload: dict) -> tuple[dict, dict, float]:
    model = resolve(aid, payload.get("model", "stew-auto"))
    msgs = _msgs(payload, model)
    opts = _opts(payload, model)
    t0 = time.time()
    body = {"model": model["base"], "messages": msgs, **opts}
    out = await ai.chat(body)
    return out, model, time.time() - t0


@router.get("/version")
async def version(a=Depends(_dep)):
    return {"version": "0.1.0-stew"}


@router.get("/tags")
async def tags(a=Depends(_dep)):
    return {"models": catalog(a["aid"])}


@router.get("/ps")
async def ps(a=Depends(_dep)):
    return {"models": _loaded()}


@router.post("/show")
async def show(b: dict, a=Depends(_dep)):
    model = resolve(a["aid"], b.get("model") or b.get("name") or "")
    params = {"temperature": model["parameters"].get("temperature", 0.7)}
    modelfile = f'FROM {model["base"]}\n' + (f'SYSTEM """{model["system"]}"""\n' if model["system"] else "")
    return {"modelfile": modelfile, "parameters": "\n".join(f"{k} {v}" for k, v in params.items()),
            "template": model.get("template") or "{{ .System }}\n{{ .Prompt }}",
            "details": details(model["base"]), "model_info": {"stew.base": model["base"]}}


@router.post("/create")
async def create(b: dict, a=Depends(_dep)):
    """Modelfile, in JSON: a base model plus a system prompt and parameters."""
    name = b.get("model") or b.get("name")
    if not name:
        raise HTTPException(400, "model name is required")
    base, _tag = _split(name)
    from_base, _t = _split(b.get("from") or b.get("base") or "qwen3")
    from_base = ALIASES.get(from_base, from_base)
    if from_base not in BASE:
        raise HTTPException(400, f"'{from_base}' is not a model this platform can serve. See /api/tags.")
    now = int(time.time())
    db.run("INSERT INTO stew_models(name,account_id,base,system,parameters,template,created_at,updated_at)"
           " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET base=excluded.base,"
           " system=excluded.system, parameters=excluded.parameters, template=excluded.template,"
           " updated_at=excluded.updated_at",
           [base, a["aid"], from_base, b.get("system") or "", json.dumps(b.get("parameters") or {}),
            b.get("template") or "", now, now])
    return {"status": "success", "model": f"{base}:latest"}


@router.delete("/delete")
async def delete(b: dict, a=Depends(_dep)):
    base, _t = _split(b.get("model") or b.get("name") or "")
    if base in BASE:
        raise HTTPException(400, "Built-in models cannot be deleted.")
    db.run("DELETE FROM stew_models WHERE account_id=? AND name=?", [a["aid"], base])
    return {"status": "success"}


@router.post("/copy")
async def copy(b: dict, a=Depends(_dep)):
    src = resolve(a["aid"], b.get("source") or "")
    dst, _t = _split(b.get("destination") or "")
    if not dst:
        raise HTTPException(400, "destination is required")
    now = int(time.time())
    db.run("INSERT INTO stew_models(name,account_id,base,system,parameters,template,created_at,updated_at)"
           " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET base=excluded.base,"
           " system=excluded.system, parameters=excluded.parameters, updated_at=excluded.updated_at",
           [dst, a["aid"], src["base"], src["system"], json.dumps(src["parameters"]), src.get("template") or "", now, now])
    return {"status": "success"}


@router.post("/embeddings")
async def embeddings(b: dict, a=Depends(_dep)):
    text = b.get("prompt") or ""
    vecs = await ai.embed([text])
    return {"embedding": vecs[0] if vecs else []}


def _stats(t0: float, out: dict, ttft: float | None = None) -> dict:
    u = out.get("usage") or {}
    total = time.time() - t0
    ev = max(0.0001, total - (ttft or 0))
    return {"total_duration": _ns(total), "load_duration": 0,
            "prompt_eval_count": int(u.get("prompt_tokens") or 0),
            "prompt_eval_cached_count": int(u.get("prompt_tokens_details", {}).get("cached_tokens") or 0),
            "prompt_eval_duration": _ns(ttft or 0),
            "eval_count": int(u.get("completion_tokens") or 0),
            "eval_duration": _ns(ev)}


def _cached(key: str) -> dict | None:
    hit = CACHE.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    return None


async def _run(aid: str, payload: dict, kind: str):
    model = resolve(aid, payload.get("model", "stew-auto"))
    msgs = _msgs(payload, model)
    opts = _opts(payload, model)
    want_stream = payload.get("stream", True) is not False
    _warm(f"{model['name']}")

    key = _cache_key(model["name"], msgs, opts)
    reuse = _cached(key) if opts.get("temperature", 0.7) == 0 else None
    if reuse:
        body = dict(reuse)
        body["prompt_eval_cached_count"] = body.get("prompt_eval_count", 0)
        if want_stream:
            return StreamingResponse(iter([json.dumps({**body, "done": False}) + "\n",
                                           json.dumps(body) + "\n"]),
                                     media_type="application/x-ndjson")
        return body

    t0 = time.time()
    out = await ai.chat({"model": model["base"], "messages": msgs, **opts})
    text = ((out.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    stats = _stats(t0, out)
    base = {"model": model["name"], "created_at": _now(), "done": True, "done_reason": "stop", **stats}

    if kind == "chat":
        final = {**base, "message": {"role": "assistant", "content": text}}
    else:
        final = {**base, "response": text}

    if opts.get("temperature", 0.7) == 0:
        CACHE[key] = (time.time(), final)
        for k in [k for k, v in CACHE.items() if time.time() - v[0] > CACHE_TTL]:
            CACHE.pop(k, None)

    if not want_stream:
        return final

    async def gen():
        if kind == "chat":
            yield json.dumps({"model": model["name"], "created_at": _now(), "done": False,
                              "message": {"role": "assistant", "content": text}}) + "\n"
        else:
            yield json.dumps({"model": model["name"], "created_at": _now(), "done": False,
                              "response": text}) + "\n"
        yield json.dumps(final) + "\n"
    return StreamingResponse(gen(), media_type="application/x-ndjson")


@router.post("/chat")
async def chat(b: dict, a=Depends(_dep)):
    return await _run(a["aid"], b, "chat")


@router.post("/generate")
async def generate(b: dict, a=Depends(_dep)):
    return await _run(a["aid"], b, "generate")


@router.post("/pull")
async def pull(b: dict, a=Depends(_dep)):
    """Nothing to download: these models are hosted. Report it the way Ollama does."""
    model = resolve(a["aid"], b.get("model") or b.get("name") or "")
    return StreamingResponse(iter([json.dumps({"status": "success", "digest": digest(model["base"]),
                                               "total": 0, "completed": 0}) + "\n"]),
                             media_type="application/x-ndjson")
