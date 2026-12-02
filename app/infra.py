"""Infrastructure facts for the console map and stack totals.

Everything here is either measured from a provider API or taken from the plan
quota the provider publishes. Nothing is simulated. Where a figure cannot be
measured it is returned as null with the reason.
"""
import time, json, urllib.request
from fastapi import APIRouter, Depends
from . import auth, config, db
from .providers import is_owner

router = APIRouter()
_C: dict = {}
TTL = 90

GB = 1000 ** 3  # providers quote decimal GB


def _get(url, token=None, timeout=8):
    h = {"Accept": "application/json", "User-Agent": "StewCloud/1.0"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def _r2_bytes():
    import boto3
    c = boto3.client("s3", endpoint_url=config.R2_ENDPOINT, aws_access_key_id=config.R2_ACCESS_KEY,
                     aws_secret_access_key=config.R2_SECRET, region_name="auto")
    n = b = 0
    for p in c.get_paginator("list_objects_v2").paginate(Bucket=config.R2_BUCKET):
        for o in p.get("Contents", []):
            n += 1
            b += o["Size"]
    return n, b


def _turso():
    if not config.TURSO_PLATFORM:
        return None
    org = _get("https://api.turso.tech/v1/organizations", config.TURSO_PLATFORM)[0]["slug"]
    dbs = _get(f"https://api.turso.tech/v1/organizations/{org}/databases", config.TURSO_PLATFORM).get("databases", [])
    plans = _get("https://api.turso.tech/v1/plans", config.TURSO_PLATFORM).get("plans", [])
    cur = _get("https://api.turso.tech/v1/organizations", config.TURSO_PLATFORM)[0].get("plan_id", "starter")
    quota = next((p["quotas"]["storage"] for p in plans if p["name"] == cur), None)
    used = 0
    regions = []
    for d in dbs:
        u = _get(f"https://api.turso.tech/v1/organizations/{org}/databases/{d['Name']}/usage", config.TURSO_PLATFORM)
        used += (u.get("database", u).get("usage", {}) or {}).get("storage_bytes", 0)
        host = d.get("Hostname", "")
        if ".aws-" in host:
            regions.append(host.split(".")[1])
    return {"used": used, "quota": quota, "plan": cur, "regions": sorted(set(regions)), "databases": len(dbs)}


def _compute():
    now = time.time()
    hit = _C.get("v")
    if hit and now - hit[0] < TTL:
        return hit[1]
    stacks = []
    errs = {}

    def add(sid, name, kind, region, used, cap, note, measured=True):
        stacks.append({"id": sid, "name": name, "kind": kind, "region": region, "used_bytes": used,
                       "capacity_bytes": cap, "note": note, "measured": measured})

    try:
        n, b = _r2_bytes()
        add("objects", "Object storage", "objects", "auto", b, 10 * GB,
            f"{n} objects. 10 GB free allowance, zero egress.")
    except Exception as e:
        errs["r2"] = str(e)[:80]
    try:
        t = _turso()
        if t:
            add("sql", "Database", "database", ",".join(t["regions"]) or "unknown", t["used"],
                t["quota"], f"{t['databases']} database on the {t['plan']} plan.")
    except Exception as e:
        errs["turso"] = str(e)[:80]
    try:
        rep = _get(f"https://api.github.com/repos/{config.GITHUB_VAULT_REPO}", config.GITHUB_TOKEN)
        add("vault", "Vault", "versioned documents", "global", (rep.get("size") or 0) * 1024, 1 * GB,
            "Git repository. Soft ceiling 1 GB per repository.")
    except Exception as e:
        errs["github"] = str(e)[:80]
    if config.NEON_TOKEN:
        try:
            pr = _get("https://console.neon.tech/api/v2/projects", config.NEON_TOKEN).get("projects", [])
            if pr:  # count capacity only once a project actually exists
                used = sum(int(p.get("synthetic_storage_size") or 0) for p in pr)
                add("pg", "Postgres", "database", "eu-central", used, len(pr) * 0.5 * GB,
                    f"{len(pr)} project(s). 0.5 GB free allowance each.", measured=True)
        except Exception as e:
            errs["neon"] = str(e)[:80]

    used = sum(s["used_bytes"] for s in stacks)
    cap = sum((s["capacity_bytes"] or 0) for s in stacks)
    out = {"stacks": stacks, "totals": {"used_bytes": used, "capacity_bytes": cap,
           "used_gb": round(used / GB, 4), "capacity_gb": round(cap / GB, 2)},
           "errors": errs, "measured_at": int(now)}
    _C["v"] = (now, out)
    return out


# Regions are listed only where the platform genuinely has a presence today.
# Each entry names what actually runs there, so the map never overstates.
REGIONS = [
    {"id": "eu-central", "city": "Frankfurt", "country": "DE", "lat": 50.11, "lon": 8.68,
     "runs": ["API engine (Render)", "SQL (Turso aws-eu-central-1)"], "state": "active"},
    {"id": "global-edge", "city": "Global edge", "country": "--", "lat": 20.0, "lon": 0.0,
     "runs": ["Site and console delivery (Vercel)", "Object storage (Cloudflare R2, auto placement)"], "state": "active"},
    {"id": "eu-north", "city": "Stockholm", "country": "SE", "lat": 59.33, "lon": 18.07,
     "runs": [], "state": "reserved",
     "note": "AWS eu-north-1 project region. Nothing provisioned until sign-in completes."},
    {"id": "af-lagos", "city": "Lagos", "country": "NG", "lat": 6.52, "lon": 3.38,
     "runs": [], "state": "planned", "note": "Stew-owned capacity. Not built."},
    {"id": "af-jnb", "city": "Johannesburg", "country": "ZA", "lat": -26.20, "lon": 28.05,
     "runs": [], "state": "planned", "note": "Planned. Not built."},
    {"id": "af-nbo", "city": "Nairobi", "country": "KE", "lat": -1.29, "lon": 36.82,
     "runs": [], "state": "planned", "note": "Planned. Not built."},
]


def _neutral_stacks(d: dict) -> dict:
    label = {"objects": "Object storage", "sql": "Database", "vault": "Versioned documents", "pg": "Relational database"}
    out = []
    for x in d["stacks"]:
        out.append({"id": x["id"], "name": label.get(x["id"], "Storage"), "kind": x["kind"], "region": "managed",
                    "used_bytes": x["used_bytes"], "capacity_bytes": x["capacity_bytes"],
                    "note": "", "measured": x["measured"]})
    return {"stacks": out, "totals": d["totals"], "errors": {k: "unavailable" for k in d["errors"]},
            "measured_at": d["measured_at"]}


def _neutral_regions(rows: list) -> list:
    res = []
    for r in rows:
        runs = ["Active"] if r["runs"] else []
        res.append({"id": r["id"], "city": r["city"], "country": r["country"], "lat": r["lat"], "lon": r["lon"],
                    "runs": runs, "state": r["state"],
                    "note": "" if r["state"] == "active" else ("Planned. Not built." if r["state"] == "planned" else "Reserved.")})
    return res


@router.get("/v1/infra/stacks")
def stacks(a=Depends(auth.console_account)):
    d = _compute()
    return d if is_owner(a) else _neutral_stacks(d)


@router.get("/v1/infra/regions")
def regions(a=Depends(auth.console_account)):
    rows = REGIONS if is_owner(a) else _neutral_regions(REGIONS)
    return {"regions": rows, "active": sum(1 for r in REGIONS if r["state"] == "active")}
