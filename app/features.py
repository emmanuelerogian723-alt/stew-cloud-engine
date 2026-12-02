"""Sub-features for each console product. Every endpoint reads or writes real
state for the calling account. Nothing here is simulated."""
import json, time, re
from collections import Counter
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from . import auth, db, config

router = APIRouter()


# ───────── storage ─────────
@router.get("/v1/storage/insights")
def storage_insights(a=Depends(auth.console_account)):
    rows = db.rows("SELECT name,size,ctype,created_at FROM files WHERE account_id=? ORDER BY created_at DESC", [a["aid"]])
    total = sum(int(r["size"] or 0) for r in rows)
    kinds = Counter()
    for r in rows:
        ct = (r["ctype"] or "").split("/")[0] or "other"
        kinds[ct if ct in ("image", "video", "audio", "text", "application") else "other"] += int(r["size"] or 0)
    biggest = sorted(rows, key=lambda r: int(r["size"] or 0), reverse=True)[:5]
    return {"files": len(rows), "bytes": total,
            "by_type": [{"type": k, "bytes": v} for k, v in kinds.most_common()],
            "largest": [{"name": r["name"], "size": int(r["size"] or 0)} for r in biggest],
            "quota_bytes": 10 * 1000 ** 3}


# ───────── database ─────────
@router.get("/v1/database/schema")
def database_schema(a=Depends(auth.console_account)):
    prefix = "u_" + a["aid"][:8].lower() + "_"
    out = []
    for t in db.rows("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE ? ORDER BY name", [prefix + "%"]):
        name = t["name"]
        cols = db.rows(f'PRAGMA table_info("{name}")')
        try:
            n = (db.one(f'SELECT COUNT(*) n FROM "{name}"') or {}).get("n", 0)
        except Exception:
            n = None
        out.append({"table": name[len(prefix):], "rows": n,
                    "columns": [{"name": c["name"], "type": c["type"] or "ANY", "pk": bool(c["pk"])} for c in cols]})
    return {"tables": out}


# ───────── memory ─────────
@router.get("/v1/memory-keys")
def memory_keys(a=Depends(auth.console_account)):
    now = int(time.time())
    rows = db.rows("SELECT k,v,expires FROM kv WHERE account_id=? ORDER BY k LIMIT 200", [a["aid"]])
    items = []
    for r in rows:
        exp = int(r["expires"] or 0)
        if exp and exp < now:
            continue
        items.append({"key": r["k"], "bytes": len(r["v"] or ""), "ttl": (exp - now) if exp else None})
    return {"keys": items}


# ───────── vector ─────────
@router.get("/v1/vector/stats")
def vector_stats(a=Depends(auth.console_account)):
    rows = db.rows("SELECT collection, COUNT(*) n FROM vectors WHERE account_id=? GROUP BY collection ORDER BY n DESC", [a["aid"]])
    return {"collections": [{"name": r["collection"], "documents": r["n"]} for r in rows],
            "total": sum(r["n"] for r in rows)}


# ───────── jobs ─────────
@router.get("/v1/jobs/summary")
def jobs_summary(a=Depends(auth.console_account)):
    rows = db.rows("SELECT status, COUNT(*) n FROM jobs WHERE account_id=? GROUP BY status", [a["aid"]])
    by = {r["status"]: r["n"] for r in rows}
    return {"by_status": by, "total": sum(by.values())}


# ───────── usage by product + 14d series ─────────
@router.get("/v1/usage/breakdown")
def usage_breakdown(a=Depends(auth.console_account)):
    rows = db.rows("""SELECT service, day, SUM(units) u FROM usage WHERE account_id=?
                      AND day >= date('now','-13 day') GROUP BY service, day ORDER BY day""", [a["aid"]])
    services = {}
    for r in rows:
        services.setdefault(r["service"], []).append({"day": r["day"], "units": r["u"]})
    return {"services": [{"service": k, "total": sum(x["units"] for x in v), "series": v} for k, v in services.items()]}


# ───────── network: saved webhook inbox event count ─────────
@router.get("/v1/network/summary")
def network_summary(a=Depends(auth.console_account)):
    try:
        n = (db.one("SELECT COUNT(*) n FROM inboxes WHERE account_id=?", [a["aid"]]) or {}).get("n", 0)
    except Exception:
        n = 0
    return {"inboxes": n}


# ───────── account-level: export everything ─────────
@router.get("/v1/account/export")
def account_export(a=Depends(auth.console_account)):
    aid = a["aid"]
    out = {"exported_at": int(time.time()), "account": {"email": a.get("email"), "plan": a.get("plan")}}
    for key, sql in {
        "files": "SELECT id,name,size,ctype,created_at FROM files WHERE account_id=?",
        "memory": "SELECT k,v,expires FROM kv WHERE account_id=?",
        "jobs": "SELECT id,kind,status,created_at FROM jobs WHERE account_id=?",
        "vectors": "SELECT id,collection,text,meta FROM vectors WHERE account_id=?",
    }.items():
        try:
            out[key] = db.rows(sql, [aid])
        except Exception:
            out[key] = []
    return out
