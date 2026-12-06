"""Model Context Protocol over HTTP (JSON-RPC 2.0). Add one URL + one key to Claude Code and every
Stew service becomes a tool: claude mcp add --transport http stew https://<engine>/mcp --header "Authorization: Bearer stew_live_..."
"""
import asyncio, json
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from . import auth, storage, memory, vector, jobs, tenant, compute, network, ai, db, plans

router = APIRouter()

def T(name, desc, props, req=None):
    return {"name": name, "description": desc,
            "inputSchema": {"type": "object", "properties": props, "required": req or list(props)}}

S = {"type": "string"}
TOOLS = [
  T("stew_memory_set", "Save a value in Stew Memory (key-value, optional TTL seconds).", {"key": S, "value": {}, "ttl": {"type": "integer"}}, ["key", "value"]),
  T("stew_memory_get", "Read a value from Stew Memory.", {"key": S}),
  T("stew_db_query", "Run one SQL statement on your private Stew Database (SQLite dialect). Tables are yours alone.", {"sql": S, "args": {"type": "array"}}, ["sql"]),
  T("stew_db_tables", "List your Stew Database tables.", {}),
  T("stew_storage_list", "List files in Stew Storage.", {}),
  T("stew_storage_put_text", "Save a text file to Stew Storage.", {"name": S, "content": S}),
  T("stew_storage_url", "Get a temporary download link for a stored file.", {"file_id": S}),
  T("stew_vector_upsert", "Add texts to a Stew Vector collection for semantic recall.", {"collection": S, "texts": {"type": "array", "items": S}}),
  T("stew_vector_search", "Find the most similar texts in a collection.", {"collection": S, "query": S, "top_k": {"type": "integer"}}, ["collection", "query"]),
  T("stew_compute_run", "Run a short python, javascript or bash snippet in a sandbox and get the output.", {"language": S, "code": S}),
  T("stew_job_create", "Queue a background job: webhook, email or echo, optionally delayed.", {"kind": S, "payload": {"type": "object"}, "delay": {"type": "integer"}}, ["kind", "payload"]),
  T("stew_job_status", "Check a job's status and result.", {"job_id": S}),
  T("stew_fetch", "Fetch a public URL through Stew Network (SSRF-safe).", {"url": S, "method": S}, ["url"]),
  T("stew_dns", "Look up DNS A/AAAA records.", {"name": S}),
  T("stew_ai_chat", "Ask a Stew AI model (stew-fast, stew-smart, stew-auto).", {"prompt": S, "model": S}, ["prompt"]),
  T("stew_usage", "Show today's usage and plan limits.", {}),
]

_REQ = {t["name"]: t["inputSchema"].get("required", []) for t in TOOLS} if "TOOLS" in globals() else {}

async def _call(aid, plan, name, a):
    need = _REQ.get(name, [])
    missing = [k for k in need if k not in a or a[k] in (None, "")]
    if missing:
        raise ValueError(f"{name} needs: " + ", ".join(missing))
    if name == "stew_memory_set": await asyncio.to_thread(memory.put, aid, a["key"], a["value"], a.get("ttl")); return "saved"
    if name == "stew_memory_get": return await asyncio.to_thread(memory.get, aid, a["key"])
    if name == "stew_db_query": return await asyncio.to_thread(tenant.execute, aid, a["sql"], a.get("args"))
    if name == "stew_db_tables": return await asyncio.to_thread(tenant.tables, aid)
    if name == "stew_storage_list": return storage.listing(aid)
    if name == "stew_storage_put_text": return await asyncio.to_thread(storage.put, aid, a["name"], a["content"].encode(), "text/plain")
    if name == "stew_storage_url": return await asyncio.to_thread(storage.sign, aid, a["file_id"])
    if name == "stew_vector_upsert": return {"upserted": await vector.upsert(aid, a["collection"], [{"text": t} for t in a["texts"]])}
    if name == "stew_vector_search": return await vector.query(aid, a["collection"], a["query"], int(a.get("top_k", 5)))
    if name == "stew_compute_run": return await compute.run(a.get("language", "python"), a["code"])
    if name == "stew_job_create": return {"id": jobs.enqueue(aid, a["kind"], a["payload"], int(a.get("delay", 0)))}
    if name == "stew_job_status": return jobs.get(aid, a["job_id"])
    if name == "stew_fetch": return await network.fetch(a["url"], a.get("method", "GET"))
    if name == "stew_dns": return await network.dns(a["name"])
    if name == "stew_ai_chat":
        d = await ai.chat({"model": a.get("model", "stew-auto"), "messages": [{"role": "user", "content": a["prompt"]}]})
        return d["choices"][0]["message"]["content"]
    if name == "stew_usage":
        return {"plan": plan, "limits": plans.limits(plan),
                "today": db.rows("SELECT service, COUNT(*) n FROM usage WHERE account_id=? AND day=? GROUP BY service", [aid, auth.today()])}
    raise ValueError(f"Unknown tool {name}")

def _svc(tool: str) -> str:
    return {"stew_memory": "memory", "stew_db": "database", "stew_storage": "storage", "stew_vector": "vector",
            "stew_compute": "compute", "stew_job": "jobs", "stew_fetch": "network", "stew_dns": "network",
            "stew_ai": "ai", "stew_usage": "keys"}[next(p for p in ["stew_memory", "stew_db", "stew_storage", "stew_vector", "stew_compute", "stew_job", "stew_fetch", "stew_dns", "stew_ai", "stew_usage"] if tool.startswith(p))]

def ok(i, result): return JSONResponse({"jsonrpc": "2.0", "id": i, "result": result})
def err(i, code, msg): return JSONResponse({"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": msg}})

@router.get("/mcp")
async def mcp_info():
    return {"name": "stew-cloud", "transport": "streamable-http", "tools": len(TOOLS),
            "connect": 'claude mcp add --transport http stew-cloud <engine-url>/mcp --header "Authorization: Bearer stew_live_..."'}

@router.post("/mcp")
async def mcp(request: Request):
    try: msg = await request.json()
    except Exception: return err(None, -32700, "Parse error")
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        return ok(mid, {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                        "serverInfo": {"name": "stew-cloud", "version": "1.0.0"},
                        "instructions": "Stew Cloud: storage, database, compute, memory, AI, vector, jobs and network behind one key."})
    if method and method.startswith("notifications/"): return Response(status_code=202)
    if method == "ping": return ok(mid, {})
    if method == "tools/list": return ok(mid, {"tools": TOOLS})
    if method == "tools/call":
        try: acct = await asyncio.to_thread(auth.current, request)
        except Exception as e: return err(mid, -32001, getattr(e, "detail", "Unauthorized: send your Stew key as a Bearer token"))
        p = msg.get("params", {}); name = p.get("name", "")
        scopes = (acct["scopes"] or "*").split(",")
        try:
            svc = _svc(name)
            if "*" not in scopes and svc not in scopes: return err(mid, -32002, f"This key is not scoped for '{svc}'")
            res = await _call(acct["aid"], acct["plan"], name, p.get("arguments") or {})
            await asyncio.to_thread(auth.meter, acct["aid"], svc)
            return ok(mid, {"content": [{"type": "text", "text": res if isinstance(res, str) else json.dumps(res, default=str)}]})
        except Exception as e:
            return ok(mid, {"isError": True, "content": [{"type": "text", "text": f"Error: {str(e)[:300]}"}]})
    return err(mid, -32601, f"Method not found: {method}")
