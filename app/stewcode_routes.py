"""HTTP surface for Stew Code."""
import asyncio, httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel

from . import auth, stewcode

router = APIRouter()


class SessionIn(BaseModel):
    name: str = "workspace"
    mode: str = "manual"


class ModeIn(BaseModel):
    mode: str


class RunIn(BaseModel):
    cmd: str
    force: bool = False


class FileIn(BaseModel):
    path: str
    content: str = ""


class PreviewIn(BaseModel):
    cmd: str
    port: int = 3000


class DecideIn(BaseModel):
    approve: bool


def _own(aid, sid):
    row = stewcode.get(aid, sid)
    if not row:
        raise HTTPException(404, "No such Stew Code session")
    return row


@router.post("/v1/code/sessions")
async def code_new(b: SessionIn, a=Depends(auth.require("compute"))):
    return await asyncio.to_thread(stewcode.create, a["aid"], b.name, b.mode)


@router.get("/v1/code/sessions")
async def code_list(a=Depends(auth.require("compute"))):
    return {"sessions": await asyncio.to_thread(stewcode.listing, a["aid"])}


@router.get("/v1/code/sessions/{sid}")
async def code_one(sid: str, a=Depends(auth.require("compute"))):
    row = await asyncio.to_thread(_own, a["aid"], sid)
    return {**row, "files": await asyncio.to_thread(stewcode.tree, sid)}


@router.post("/v1/code/sessions/{sid}/mode")
async def code_mode(sid: str, b: ModeIn, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    return await asyncio.to_thread(stewcode.set_mode, a["aid"], sid, b.mode)


@router.post("/v1/code/sessions/{sid}/run")
async def code_run(sid: str, b: RunIn, a=Depends(auth.require("compute"))):
    row = await asyncio.to_thread(_own, a["aid"], sid)
    out = await stewcode.run(sid, b.cmd, row["mode"], b.force)
    auth.meter(a["aid"], "compute", 1, plan=a["plan"])
    return out


@router.get("/v1/code/sessions/{sid}/tree")
async def code_tree(sid: str, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    return {"files": await asyncio.to_thread(stewcode.tree, sid)}


@router.get("/v1/code/sessions/{sid}/file")
async def code_read(sid: str, path: str, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    try:
        return {"path": path, "content": await asyncio.to_thread(stewcode.read_file, sid, path)}
    except LookupError as e:
        raise HTTPException(404, str(e))
    except PermissionError as e:
        raise HTTPException(400, str(e))


@router.post("/v1/code/sessions/{sid}/file")
async def code_write(sid: str, b: FileIn, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    try:
        return await asyncio.to_thread(stewcode.write_file, sid, b.path, b.content)
    except PermissionError as e:
        raise HTTPException(400, str(e))


@router.get("/v1/code/approvals")
async def code_approvals(a=Depends(auth.require("compute"))):
    return {"approvals": await asyncio.to_thread(stewcode.approvals, a["aid"])}


@router.post("/v1/code/approvals/{apid}")
async def code_decide(apid: str, b: DecideIn, a=Depends(auth.require("compute"))):
    try:
        row = await asyncio.to_thread(stewcode.decide, a["aid"], apid, b.approve)
    except LookupError as e:
        raise HTTPException(404, str(e))
    if not b.approve:
        return {"status": "denied", "approval_id": apid}
    return await stewcode.run(row["session_id"], row["cmd"], "auto")


@router.post("/v1/code/sessions/{sid}/preview")
async def code_preview(sid: str, b: PreviewIn, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    out = await asyncio.to_thread(stewcode.start_preview, sid, b.cmd, b.port)
    await asyncio.sleep(2.5)
    out["alive"] = await asyncio.to_thread(stewcode.preview_alive, b.port)
    out["url"] = f"/api/v1/code/sessions/{sid}/preview/"
    return out


@router.post("/v1/code/sessions/{sid}/preview/stop")
async def code_preview_stop(sid: str, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    return await asyncio.to_thread(stewcode.stop_preview, sid)


@router.get("/v1/code/sessions/{sid}/shot")
async def code_shot(sid: str, path: str = "/", a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    try:
        f = await stewcode.screenshot(sid, path)
    except LookupError as e:
        raise HTTPException(409, str(e))
    except RuntimeError as e:
        raise HTTPException(501, str(e))
    return FileResponse(f, media_type="image/png")


@router.post("/v1/code/sessions/{sid}/preview/token")
async def code_preview_token(sid: str, a=Depends(auth.require("compute"))):
    await asyncio.to_thread(_own, a["aid"], sid)
    return {"url": f"/api/v1/code/sessions/{sid}/preview?t=" + stewcode.preview_token(sid), "ttl": 3600}


async def _proxy(sid: str, path: str, t: str, request: Request):
    if t:
        if not stewcode.preview_token_ok(sid, t):
            raise HTTPException(401, "That preview link has expired")
    else:
        a = auth.require("compute")(request)
        await asyncio.to_thread(_own, a["aid"], sid)
    row = await asyncio.to_thread(stewcode.get_any, sid)
    port = (row or {}).get("port")
    if not port or not await asyncio.to_thread(stewcode.preview_alive, port):
        raise HTTPException(409, "No preview is running. Start one with POST /preview")
    async with httpx.AsyncClient(timeout=20, follow_redirects=False) as c:
        r = await c.get(f"http://127.0.0.1:{int(port)}/{path}")
    return Response(content=r.content, status_code=r.status_code,
                    media_type=r.headers.get("content-type", "text/html"))


@router.get("/v1/code/sessions/{sid}/preview")
async def code_proxy_root(sid: str, t: str = "", request: Request = None):
    return await _proxy(sid, "", t, request)


@router.get("/v1/code/sessions/{sid}/preview/{path:path}")
async def code_proxy(sid: str, path: str, t: str = "", request: Request = None):
    return await _proxy(sid, path, t, request)
