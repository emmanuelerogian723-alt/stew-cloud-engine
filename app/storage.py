"""Stew Storage: S3-compatible object storage on Cloudflare R2, zero egress."""
import boto3, secrets, time, mimetypes, io
from .squeeze import THRESHOLD
from botocore.config import Config
from . import config, db

_c = None
def client():
    global _c
    if _c is None:
        _c = boto3.client("s3", endpoint_url=config.R2_ENDPOINT,
                          aws_access_key_id=config.R2_ACCESS_KEY, aws_secret_access_key=config.R2_SECRET,
                          region_name="auto",
                          config=Config(signature_version="s3v4", retries={"max_attempts": 2}))
    return _c

def _key(account_id: str, file_id: str, name: str) -> str:
    safe = "".join(c for c in name if c.isalnum() or c in "._-")[:80] or "file"
    return f"{account_id}/{file_id}/{safe}"

def put(account_id: str, name: str, data: bytes, ctype: str | None = None) -> dict:
    fid = "file_" + secrets.token_hex(6)
    ctype = ctype or mimetypes.guess_type(name)[0] or "application/octet-stream"
    k = _key(account_id, fid, name)
    squeezed = None
    if len(data) >= THRESHOLD:
        try:
            from . import squeeze
            squeezed = squeeze.store(account_id, fid, data)
            k = "squeeze:" + fid          # chunks carry the bytes; this key is the manifest
        except Exception:
            squeezed = None
    if squeezed is None:
        client().put_object(Bucket=config.R2_BUCKET, Key=k, Body=data, ContentType=ctype)
    db.run("INSERT INTO files(id,account_id,name,size,ctype,r2_key,created_at) VALUES(?,?,?,?,?,?,?)",
           [fid, account_id, name, len(data), ctype, k, int(time.time())])
    out = {"id": fid, "name": name, "size": len(data), "content_type": ctype}
    if squeezed:
        out["squeeze"] = squeezed
    return out

def listing(account_id: str, limit: int = 100) -> list[dict]:
    return db.rows("SELECT id,name,size,ctype content_type,created_at FROM files "
                   "WHERE account_id=? ORDER BY created_at DESC LIMIT ?", [account_id, limit])

def sign(account_id: str, file_id: str, expires: int = 900) -> str | None:
    row = db.one("SELECT r2_key FROM files WHERE id=? AND account_id=?", [file_id, account_id])
    if not row: return None
    return client().generate_presigned_url("get_object",
        Params={"Bucket": config.R2_BUCKET, "Key": row["r2_key"]}, ExpiresIn=expires)

def presign_upload(account_id: str, name: str, ctype: str, expires: int = 900) -> dict:
    fid = "file_" + secrets.token_hex(6)
    k = _key(account_id, fid, name)
    url = client().generate_presigned_url("put_object",
        Params={"Bucket": config.R2_BUCKET, "Key": k, "ContentType": ctype}, ExpiresIn=expires)
    db.run("INSERT INTO files(id,account_id,name,size,ctype,r2_key,created_at) VALUES(?,?,?,?,?,?,?)",
           [fid, account_id, name, 0, ctype, k, int(time.time())])
    return {"id": fid, "upload_url": url, "method": "PUT", "headers": {"Content-Type": ctype},
            "expires_in": expires}

def delete(account_id: str, file_id: str) -> bool:
    row = db.one("SELECT r2_key FROM files WHERE id=? AND account_id=?", [file_id, account_id])
    if not row: return False
    client().delete_object(Bucket=config.R2_BUCKET, Key=row["r2_key"])
    db.run("DELETE FROM files WHERE id=?", [file_id])
    return True

def used_bytes(account_id: str) -> int:
    return db.one("SELECT COALESCE(SUM(size),0) n FROM files WHERE account_id=?", [account_id])["n"]

def open_stream(account_id: str, file_id: str):
    """Stream a stored object through our own domain instead of a provider URL."""
    row = db.one("SELECT name, ctype, r2_key FROM files WHERE id=? AND account_id=?", [file_id, account_id])
    if not row:
        return None
    if str(row["r2_key"]).startswith("squeeze:"):
        from . import squeeze
        data = squeeze.load(account_id, str(row["r2_key"]).split(":", 1)[1])
        if data is None:
            return None
        return {"body": io.BytesIO(data), "ctype": row["ctype"] or "application/octet-stream", "name": row["name"]}
    obj = client().get_object(Bucket=config.R2_BUCKET, Key=row["r2_key"])
    return {"body": obj["Body"], "ctype": row["ctype"] or "application/octet-stream", "name": row["name"]}
