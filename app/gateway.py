"""Stew Models: an OpenRouter-style gateway.

One OpenAI-compatible endpoint, a curated catalogue, several upstream lanes.
Access is enforced on the server by plan tier, never by the UI.

Lanes
  groq        free-tier upstream, very fast
  openrouter  free open models
  hf          Hugging Face inference router. Needs prepaid credit on the HF account;
              until it has some, models on this lane report `unavailable` honestly
              and the router falls back to the next lane.
"""
import json, time, httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from . import auth, config, db, plans

router = APIRouter()

TIER_RANK = {"free": 0, "builder": 1, "startup": 2, "scale": 3}

# id, display name, maker, family, context, min plan, capabilities, blurb, lanes (lane, upstream id), $/M tokens (ngn)
CATALOG = [
  {"id": "stew/llama-3.3-70b", "name": "Llama 3.3 70B", "maker": "Meta", "ctx": 128000, "tier": "builder",
   "caps": ["chat", "tools"], "blurb": "Reliable all-rounder for assistants, support and writing.",
   "lanes": [("hf", "meta-llama/Llama-3.3-70B-Instruct")], "ngn_per_m": 900},
  {"id": "stew/qwen3-235b", "name": "Qwen3 235B", "maker": "Alibaba", "ctx": 262144, "tier": "startup",
   "caps": ["chat", "reasoning", "tools"], "blurb": "Very large mixture-of-experts model for hard, multi-step work.",
   "lanes": [("hf", "Qwen/Qwen3-235B-A22B-Instruct-2507")], "ngn_per_m": 2400},
  {"id": "stew/deepseek-v3", "name": "DeepSeek V3.2", "maker": "DeepSeek", "ctx": 128000, "tier": "builder",
   "caps": ["chat", "reasoning", "code"], "blurb": "Strong reasoning and code at a very low price per token.",
   "lanes": [("hf", "deepseek-ai/DeepSeek-V3.2")], "ngn_per_m": 700},
  {"id": "stew/gpt-oss-120b", "name": "GPT-OSS 120B", "maker": "OpenAI", "ctx": 131072, "tier": "free",
   "caps": ["chat", "reasoning", "tools"], "blurb": "Open-weight reasoning model. Fast and capable.",
   "lanes": [("groq", "openai/gpt-oss-120b"), ("hf", "openai/gpt-oss-120b")], "ngn_per_m": 0},
  {"id": "stew/gpt-oss-20b", "name": "GPT-OSS 20B", "maker": "OpenAI", "ctx": 131072, "tier": "free",
   "caps": ["chat", "tools"], "blurb": "Small and quick. Best for high volume and low latency.",
   "lanes": [("groq", "openai/gpt-oss-20b"), ("hf", "openai/gpt-oss-20b")], "ngn_per_m": 0},
  {"id": "stew/qwen3-27b", "name": "Qwen3.8 27B", "maker": "Alibaba", "ctx": 131072, "tier": "free",
   "caps": ["chat", "reasoning", "multilingual"], "blurb": "Balanced speed and quality with strong multilingual support.",
   "lanes": [("groq", "qwen/qwen3.8-27b"), ("hf", "Qwen/Qwen3.8-27B")], "ngn_per_m": 0},
  {"id": "stew/nemotron-ultra", "name": "Nemotron 3 Ultra 550B", "maker": "NVIDIA", "ctx": 1000000, "tier": "builder",
   "caps": ["chat", "reasoning", "long-context"], "blurb": "Huge model with a one million token context window.",
   "lanes": [("openrouter", "nvidia/nemotron-3-ultra-550b-a55b:free")], "ngn_per_m": 600},
  {"id": "stew/nemotron-vision", "name": "Nemotron 3.5 Super VL", "maker": "NVIDIA", "ctx": 1000000, "tier": "builder",
   "caps": ["chat", "vision", "long-context"], "blurb": "Reads images alongside text. Charts, screenshots, documents.",
   "lanes": [("openrouter", "nvidia/nemotron-3.5-super-vl:free")], "ngn_per_m": 600},
  {"id": "stew/ernie-flash", "name": "ERNIE 5.5 Flash", "maker": "Baidu", "ctx": 1024000, "tier": "builder",
   "caps": ["chat", "long-context"], "blurb": "Fast model built for very long documents.",
   "lanes": [("openrouter", "baidu/ernie-5.5-flash-preview:free")], "ngn_per_m": 500},
]
BY_ID = {m["id"]: m for m in CATALOG}

LANE_URL = {"groq": "https://api.groq.com/openai/v1/chat/completions",
            "openrouter": "https://openrouter.ai/api/v1/chat/completions",
            "hf": "https://router.huggingface.co/v1/chat/completions"}


def _key(lane: str) -> str:
    return {"groq": config.GROQ_KEY, "openrouter": config.OPENROUTER_KEY, "hf": config.HF_TOKEN}.get(lane, "")


# Lane health is learned from real responses, so the catalogue never claims what it cannot serve.
_LANE: dict[str, dict] = {}
LANE_TTL = 300


def _mark(lane: str, ok: bool, reason: str = ""):
    _LANE[lane] = {"ok": ok, "reason": reason, "at": time.time()}


# A lane is only reported available after a real, tiny completion succeeds.
_PROBE = {"hf": ("meta-llama/Llama-3.1-8B-Instruct", None), "groq": ("openai/gpt-oss-20b", None),
          "openrouter": ("nvidia/nemotron-3.5-lightning:free", None)}
PROBE_TTL = 600


def probe_lane(lane: str) -> dict:
    """Synchronous one-token probe. Cached, so the catalogue stays cheap."""
    st = _LANE.get(lane)
    if st and time.time() - st["at"] < PROBE_TTL:
        return {"ok": st["ok"], "reason": st["reason"]}
    if not _key(lane):
        _mark(lane, False, "no credentials")
        return _LANE[lane]
    model = _PROBE[lane][0]
    try:
        r = httpx.post(LANE_URL[lane], headers={"Authorization": f"Bearer {_key(lane)}", "content-type": "application/json"},
                       json={"model": model, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 8}, timeout=20)
        if r.status_code == 200:
            _mark(lane, True)
        elif r.status_code == 402:
            _mark(lane, False, "upstream credit required")
        elif r.status_code in (401, 403):
            _mark(lane, False, "upstream refused credentials")
        elif r.status_code == 429:
            _mark(lane, True)  # rate limited means the lane is alive and funded
        else:
            _mark(lane, False, f"upstream returned {r.status_code}")
    except Exception as e:
        _mark(lane, False, "upstream unreachable")
    return {"ok": _LANE[lane]["ok"], "reason": _LANE[lane]["reason"]}


def _lane_ok(lane: str) -> bool:
    return bool(probe_lane(lane)["ok"])


def _lane_state(lane: str) -> dict:
    return probe_lane(lane)


def _allowed(plan: str, m: dict) -> bool:
    return TIER_RANK.get(plan, 0) >= TIER_RANK[m["tier"]]


def _view(m: dict, plan: str | None, owner: bool = False) -> dict:
    states = [_lane_state(l) for l, _ in m["lanes"]]
    live = any(s["ok"] for s in states)
    reason = "" if live else (states[0]["reason"] if states else "no lane")
    if reason and not owner:
        reason = "Temporarily unavailable"
    if plan is None:
        unlocked = None
    else:
        unlocked = _allowed(plan, m)
    return {"id": m["id"], "name": m["name"], "maker": m["maker"], "context": m["ctx"], "tier": m["tier"],
            "capabilities": m["caps"], "description": m["blurb"], "price_ngn_per_million_tokens": m["ngn_per_m"],
            "available": live, "unavailable_reason": reason, "unlocked": unlocked}


@router.get("/v1/stew-models")
def list_models(request: Request):  # sync def: FastAPI runs it in a worker thread
    """Public catalogue. Adds `unlocked` when the caller is signed in."""
    plan, owner = None, False
    try:
        raw = auth.bearer(request)
        s = auth.session_account(raw) if raw.startswith("stew_sess_") else None
        if s:
            plan = s["plan"]
            owner = (s.get("email") or "").lower() in config.OWNER_EMAILS
        elif raw.startswith("stew_"):
            cur = auth.current(request)
            plan = cur["plan"]
            owner = (cur.get("email") or "").lower() in config.OWNER_EMAILS
    except Exception:
        plan = None
    return {"object": "list", "data": [_view(m, plan, owner) for m in CATALOG], "plan": plan,
            "tiers": ["free", "builder", "startup", "scale"]}


def _month_start() -> str:
    return auth.today()[:8] + "01"


async def _call(lane, upstream, payload, stream=False):
    h = {"Authorization": f"Bearer {_key(lane)}", "content-type": "application/json"}
    if lane == "openrouter":
        h["HTTP-Referer"] = "https://stew-cloud.vercel.app"
        h["X-Title"] = "Stew Cloud"
    return {**payload, "model": upstream, "stream": stream}, h


@router.post("/v1/stew/chat/completions")
async def chat(request: Request, a=Depends(auth.require("ai"))):
    body = await request.json()
    mid = body.get("model")
    m = BY_ID.get(mid)
    if not m:
        raise HTTPException(404, f"Unknown model '{mid}'. List models at GET /v1/stew-models.")
    if not _allowed(a["plan"], m):
        raise HTTPException(403, f"{m['name']} is available on the {m['tier'].title()} plan and above. Upgrade to use it.")
    cap = plans.limits(a["plan"])["ai_tokens_month"]
    used = db.one("SELECT COALESCE(SUM(units),0) n FROM usage WHERE account_id=? AND service='ai_tokens' AND day>=?",
                  [a["aid"], _month_start()])["n"]
    if used >= cap:
        raise HTTPException(402, "Monthly AI token allowance reached. Upgrade your plan.")
    auth.meter(a["aid"], "ai")
    payload = {k: v for k, v in body.items() if k not in ("model", "stream")}
    import asyncio
    oks = await asyncio.gather(*[asyncio.to_thread(_lane_ok, l) for l, _ in m["lanes"]])
    lanes = [(l, u) for (l, u), ok in zip(m["lanes"], oks) if ok]
    if not lanes:
        raise HTTPException(503, f"{m['name']} is temporarily unavailable. Try again shortly or pick another model.")
    if body.get("stream"):
        return StreamingResponse(_stream(lanes, payload, mid, a), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
    last = "no lane answered"
    async with httpx.AsyncClient(timeout=90) as c:
        for lane, up in lanes:
            p, h = await _call(lane, up, payload)
            try:
                r = await c.post(LANE_URL[lane], headers=h, json=p)
            except Exception as e:
                last = f"{lane}: {type(e).__name__}"
                continue
            if r.status_code == 200:
                d = r.json()
                _mark(lane, True)
                d["model"] = mid
                d["x_stew"] = {"lane": lane}
                auth.meter(a["aid"], "ai_tokens", (d.get("usage") or {}).get("total_tokens", 0))
                return d
            if r.status_code == 402:
                _mark(lane, False, "upstream credit required")
            elif r.status_code in (401, 403):
                _mark(lane, False, "upstream refused credentials")
            last = f"{lane}: {r.status_code}"
    raise HTTPException(502, f"No upstream answered for {m['name']} ({last}).")


async def _stream(lanes, payload, mid, a):
    async with httpx.AsyncClient(timeout=None) as c:
        for lane, up in lanes:
            p, h = await _call(lane, up, payload, stream=True)
            try:
                async with c.stream("POST", LANE_URL[lane], headers=h, json=p) as r:
                    if r.status_code != 200:
                        if r.status_code == 402:
                            _mark(lane, False, "upstream credit required")
                        continue
                    _mark(lane, True)
                    async for line in r.aiter_lines():
                        if line:
                            yield line.replace(up, mid) + "\n\n"
                    return
            except Exception:
                continue
    yield 'data: {"error":"no upstream answered"}\n\n'


@router.get("/v1/stew-models/lanes")
def lanes(a=Depends(auth.console_account)):
    from .providers import is_owner
    if not is_owner(a):
        raise HTTPException(403, "Owner only")
    return {"lanes": {l: _lane_state(l) for l in ("groq", "openrouter", "hf")}}
