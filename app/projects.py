"""Projects: the workspace a person actually opens Stew Cloud into.

A project is the unit a user thinks in ("the shop app", "the internal tool"), not a
product. It carries its own status, its own activity clock and its own region, and it
is what the console shows first. Storage is not multiplied by projects: the plan's
database and storage allowance is shared across every project on the account, so three
free projects do not mean three free databases.
"""
import re, time
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from . import auth, db, plans

router = APIRouter()

ACTIVE, PAUSED = "active", "paused"
IDLE_DAYS = {"free": 7, "builder": 14, "startup": 30, "scale": 90}


def init():
    db.run("""CREATE TABLE IF NOT EXISTS projects(
        id TEXT PRIMARY KEY, account_id TEXT, name TEXT, slug TEXT, status TEXT,
        region TEXT, notes TEXT, created_at REAL, last_active REAL, paused_at REAL)""")
    db.run("""CREATE TABLE IF NOT EXISTS egress(account_id TEXT, month TEXT, mb REAL)""")
    for col, decl in (("pin_hash", "TEXT DEFAULT ''"), ("color", "TEXT DEFAULT 'blue'")):
        try:
            db.run("ALTER TABLE projects ADD COLUMN %s %s" % (col, decl))
        except Exception:
            pass


def _slug(name: str, aid: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (name or "project").lower()).strip("-")[:40] or "project"
    n, slug = 2, base
    while db.one("SELECT 1 x FROM projects WHERE account_id=? AND slug=?", [aid, slug]):
        slug = f"{base}-{n}"; n += 1
    return slug


def _limit(plan: str) -> int:
    return int(plans.limits(plan).get("projects") or 3)


def _count(aid: str) -> int:
    return db.one("SELECT COUNT(*) n FROM projects WHERE account_id=?", [aid])["n"]


def _own(aid: str, pid: str) -> dict:
    r = db.one("SELECT * FROM projects WHERE id=? AND account_id=?", [pid, aid])
    if not r:
        raise HTTPException(404, "No such project")
    return r


def row(r: dict) -> dict:
    return {"id": r["id"], "name": r["name"], "slug": r["slug"], "status": r["status"],
            "region": r["region"], "notes": r["notes"] or "", "created_at": r["created_at"],
            "last_active": r["last_active"], "paused_at": r["paused_at"],
            "color": r.get("color") or "blue", "locked": bool(r.get("pin_hash"))}


def list_projects(aid: str) -> dict:
    rows = db.rows("SELECT * FROM projects WHERE account_id=? ORDER BY created_at DESC", [aid])
    return {"projects": [row(r) for r in rows]}


def create(aid: str, plan: str, name: str, region: str = "eu-north-1", notes: str = "",
           color: str = "blue") -> dict:
    lim = _limit(plan)
    if _count(aid) >= lim:
        raise HTTPException(402, f"The {plan} plan allows {lim} projects. Upgrade to add more.")
    pid = "prj_" + auth.new_key()[0][:16]
    now = time.time()
    db.run("INSERT INTO projects(id,account_id,name,slug,status,region,notes,created_at,last_active,paused_at,color) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           [pid, aid, (name or "Untitled project").strip()[:60], _slug(name, aid), ACTIVE,
            region, notes[:300], now, now, 0, (color or "blue")[:16]])
    return row(db.one("SELECT * FROM projects WHERE id=?", [pid]))


def get(aid: str, pid: str) -> dict:
    r = db.one("SELECT * FROM projects WHERE id=? AND account_id=?", [pid, aid])
    if not r:
        raise HTTPException(404, "No such project")
    return row(r)


def touch(aid: str, pid: str):
    db.run("UPDATE projects SET last_active=? WHERE id=? AND account_id=?", [time.time(), pid, aid])


def set_status(aid: str, pid: str, status: str) -> dict:
    if status not in (ACTIVE, PAUSED):
        raise HTTPException(400, "status must be active or paused")
    get(aid, pid)
    now = time.time()
    if status == ACTIVE:
        db.run("UPDATE projects SET status=?, paused_at=0, last_active=? WHERE id=? AND account_id=?",
               [ACTIVE, now, pid, aid])
    else:
        db.run("UPDATE projects SET status=?, paused_at=? WHERE id=? AND account_id=?",
               [PAUSED, now, pid, aid])
    return get(aid, pid)


def rename(aid: str, pid: str, name: str = None, notes: str = None) -> dict:
    get(aid, pid)
    if name:
        db.run("UPDATE projects SET name=? WHERE id=? AND account_id=?", [name.strip()[:60], pid, aid])
    if notes is not None:
        db.run("UPDATE projects SET notes=? WHERE id=? AND account_id=?", [notes[:300], pid, aid])
    return get(aid, pid)


def delete(aid: str, pid: str) -> dict:
    get(aid, pid)
    db.run("DELETE FROM projects WHERE id=? AND account_id=?", [pid, aid])
    return {"deleted": pid}


def sweep(aid: str, plan: str) -> dict:
    """Pause projects that have gone quiet. Idle projects stop consuming and stop answering."""
    days = IDLE_DAYS.get(plan, 7)
    cutoff = time.time() - days * 86400
    rows = db.rows("SELECT id,name FROM projects WHERE account_id=? AND status=? AND last_active<?",
                   [aid, ACTIVE, cutoff])
    for r in rows:
        db.run("UPDATE projects SET status=?, paused_at=? WHERE id=?",
               [PAUSED, time.time(), r["id"]])
    return {"paused": [r["name"] for r in rows], "idle_days": days}


def summary(aid: str, plan: str) -> dict:
    lim = plans.limits(plan)
    used = _count(aid)
    active = db.one("SELECT COUNT(*) n FROM projects WHERE account_id=? AND status=?", [aid, ACTIVE])["n"]
    dbsize = 0
    try:
        from . import tenant
        dbsize = (tenant.usage(aid) or {}).get('mb', 0)
    except Exception:
        pass
    files = db.one("SELECT COUNT(*) n, COALESCE(SUM(size),0) b FROM files WHERE account_id=?", [aid]) or {}
    return {"projects": used, "limit": _limit(plan), "active": active,
            "shared": {"db_mb": round(dbsize, 2), "db_limit_mb": lim.get("db_mb"),
                       "storage_mb": round((files.get("b") or 0) / 1048576, 2),
                       "storage_limit_mb": lim.get("storage_mb")},
            "idle_days": IDLE_DAYS.get(plan, 7), "plan": plan}


# ── API ────────────────────────────────────────────────────────
class NewProject(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    region: str = "eu-north-1"
    notes: str = ""


class PatchProject(BaseModel):
    name: str | None = None
    notes: str | None = None
    status: str | None = None


def _dep(request: Request):
    return auth.current(request)


@router.get("/v1/projects")
async def projects_list(request: Request, a=Depends(_dep)):
    return list_projects(a["aid"])


@router.get("/v1/projects/summary")
async def projects_summary(request: Request, a=Depends(_dep)):
    return summary(a["aid"], a["plan"])


@router.post("/v1/projects")
async def projects_create(b: NewProject, request: Request, a=Depends(_dep)):
    p = create(a["aid"], a["plan"], b.name, b.region, b.notes)
    return {"project": p, "summary": summary(a["aid"], a["plan"])}


@router.get("/v1/projects/{pid}")
async def projects_get(pid: str, request: Request, a=Depends(_dep)):
    return {"project": get(a["aid"], pid)}


@router.patch("/v1/projects/{pid}")
async def projects_patch(pid: str, b: PatchProject, request: Request, a=Depends(_dep)):
    p = rename(a["aid"], pid, b.name, b.notes)
    if b.status:
        p = set_status(a["aid"], pid, b.status)
    return {"project": p}


@router.post("/v1/projects/{pid}/touch")
async def projects_touch(pid: str, request: Request, a=Depends(_dep)):
    touch(a["aid"], pid)
    return {"ok": True}


@router.delete("/v1/projects/{pid}")
async def projects_delete(pid: str, request: Request, a=Depends(_dep)):
    return delete(a["aid"], pid)


@router.post("/v1/projects/sweep")
async def projects_sweep(request: Request, a=Depends(_dep)):
    return sweep(a["aid"], a["plan"])


try:
    init()
except Exception:
    pass  # the database may not be reachable yet; routes retry on first use



# ── project secret code ──────────────────────────────────────────
class PinIn(BaseModel):
    pin: str


def set_pin(aid: str, pid: str, pin: str) -> dict:
    p = _own(aid, pid)
    pin = (pin or "").strip()
    if pin and not (4 <= len(pin) <= 32):
        raise HTTPException(400, "A secret code must be 4 to 32 characters")
    db.run("UPDATE projects SET pin_hash=? WHERE id=?", [auth.pw_hash(pin) if pin else "", p["id"]])
    return {"ok": True, "locked": bool(pin)}


def unlock(aid: str, pid: str, pin: str) -> dict:
    p = _own(aid, pid)
    if not p.get("pin_hash"):
        return {"ok": True, "locked": False}
    if not auth.pw_verify((pin or "").strip(), p["pin_hash"]):
        raise HTTPException(403, "That secret code is not right")
    return {"ok": True, "locked": True}


@router.post("/{pid}/pin")
async def route_set_pin(pid: str, b: PinIn, a=Depends(auth.require("projects"))):
    return await asyncio.to_thread(set_pin, a["aid"], pid, b.pin)


@router.post("/{pid}/unlock")
async def route_unlock(pid: str, b: PinIn, a=Depends(auth.require("projects"))):
    return await asyncio.to_thread(unlock, a["aid"], pid, b.pin)
