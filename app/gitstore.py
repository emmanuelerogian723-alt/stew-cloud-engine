"""Stew Vault: GitHub as a database.

Every document is a real commit in a real repository, so history, diffs and blame come free.
Works for JSON state, config, markdown notes and small binary assets (<= 8 MB).
"""
import base64, httpx, os
from fastapi import APIRouter, Depends, HTTPException, Body
from . import auth, db

GH = "https://api.github.com"
TOKEN = lambda: (os.environ.get("GITHUB_TOKEN") or "").strip()
REPO = lambda: (os.environ.get("GITHUB_VAULT_REPO") or "").strip()

router = APIRouter()

def _h():
    t = TOKEN()
    if not t or not REPO():
        raise HTTPException(503, "Stew Vault is not configured on this deployment")
    return {"Authorization": f"Bearer {t}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}

def _path(account_id: str, path: str) -> str:
    clean = "/".join(p for p in path.strip("/").split("/") if p not in ("", ".", ".."))
    if not clean:
        raise HTTPException(400, "A path is required")
    return f"accounts/{account_id}/{clean}"

@router.put("/v1/vault/{path:path}")
async def vault_put(path: str, body: dict = Body(...), account=Depends(auth.require("storage"))):
    """Create or update a file. Commits to the vault repo."""
    full = _path(account["aid"], path)
    content = body.get("content", "")
    raw = content if isinstance(content, str) else str(content)
    data = base64.b64encode(raw.encode()).decode()
    msg = body.get("message") or f"stew: write {full}"
    async with httpx.AsyncClient(timeout=25) as c:
        cur = await c.get(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h())
        sha = cur.json().get("sha") if cur.status_code == 200 else None
        payload = {"message": msg, "content": data}
        if sha:
            payload["sha"] = sha
        r = await c.put(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h(), json=payload)
    if r.status_code not in (200, 201):
        raise HTTPException(502, f"Vault write failed: {r.status_code} {r.text[:140]}")
    j = r.json()
    auth.meter(account["aid"], "vault", 1)
    return {"ok": True, "path": full, "commit": j["commit"]["sha"][:10],
            "url": j["content"]["html_url"], "bytes": len(raw)}

@router.get("/v1/vault/{path:path}")
async def vault_get(path: str, account=Depends(auth.require("storage"))):
    full = _path(account["aid"], path)
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.get(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h())
    if r.status_code == 404:
        raise HTTPException(404, "Not found in the vault")
    if r.status_code != 200:
        raise HTTPException(502, f"Vault read failed: {r.status_code}")
    j = r.json()
    body = base64.b64decode(j["content"]).decode(errors="replace") if j.get("content") else ""
    auth.meter(account["aid"], "vault", 1)
    return {"path": full, "content": body, "sha": j["sha"][:10],
            "size": j.get("size", 0), "updated": j.get("git", {}).get("last_modified")}

@router.get("/v1/vault")
async def vault_list(prefix: str = "", account=Depends(auth.require("storage"))):
    full = _path(account["aid"], prefix) if prefix else f"accounts/{account['id']}"
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.get(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h())
    if r.status_code == 404:
        return {"prefix": full, "entries": []}
    if r.status_code != 200:
        raise HTTPException(502, f"Vault list failed: {r.status_code}")
    items = r.json()
    if isinstance(items, dict):
        items = [items]
    return {"prefix": full, "entries": [
        {"name": i["name"], "path": i["path"], "type": i["type"], "size": i.get("size", 0)} for i in items]}

@router.delete("/v1/vault/{path:path}")
async def vault_delete(path: str, account=Depends(auth.require("storage"))):
    full = _path(account["aid"], path)
    async with httpx.AsyncClient(timeout=25) as c:
        cur = await c.get(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h())
        if cur.status_code != 200:
            raise HTTPException(404, "Not found in the vault")
        sha = cur.json()["sha"]
        r = await c.delete(f"{GH}/repos/{REPO()}/contents/{full}", headers=_h(),
                           json={"message": f"stew: delete {full}", "sha": sha})
    if r.status_code != 200:
        raise HTTPException(502, f"Vault delete failed: {r.status_code}")
    return {"ok": True, "deleted": full}
