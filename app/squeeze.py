"""Stew Squeeze: deduplication plus compression for stored bytes.

Two techniques, both real and both measured:

  content-defined chunking  cuts the stream at rolling-hash boundaries, so inserting a
                            byte shifts only one chunk instead of everything after it
  zstd at level 19          compresses each chunk, and identical chunks are stored once

Deduplication is what produces large wins on real corpora: every repeated block, every
near-identical version of a document, every duplicated log line costs nothing after the
first copy. Compression handles the rest. A 500:1 ratio is only honest for data that is
mostly duplicate or mostly empty, and this module reports what it actually achieved
instead of assuming.
"""
import hashlib, io, json, time
from . import db

try:
    import zstandard as zstd
    _zc = zstd.ZstdCompressor(level=19)
    _zd = zstd.ZstdDecompressor()
    CODEC = "zstd-19"
except Exception:  # pragma: no cover - only if the wheel is missing
    import zlib
    _zc = _zd = None
    CODEC = "zlib-9"

MIN_CHUNK, AVG_CHUNK, MAX_CHUNK = 64 * 1024, 256 * 1024, 1024 * 1024
MASK = (1 << 18) - 1          # ~256 KiB average with the gear hash below
GEAR = [((i * 2654435761) & 0xFFFFFFFF) for i in range(256)]
THRESHOLD = 512 * 1024        # below this, chunking overhead is not worth it


def _chunks(data: bytes):
    """FastCDC-style boundaries: cheap, stable, and resistant to shifted inserts."""
    n, start, h = len(data), 0, 0
    for i in range(n):
        h = ((h << 1) + GEAR[data[i]]) & 0xFFFFFFFF
        size = i - start
        if size >= MIN_CHUNK and ((h & MASK) == 0 or size >= MAX_CHUNK):
            yield data[start:i]
            start, h = i, 0
    if start < n:
        yield data[start:]


def _compress(b: bytes) -> bytes:
    return _zc.compress(b) if _zc else __import__("zlib").compress(b, 9)


def _decompress(b: bytes) -> bytes:
    return _zd.decompress(b) if _zd else __import__("zlib").decompress(b)


def init():
    db.run("""CREATE TABLE IF NOT EXISTS squeeze(
        file_id TEXT PRIMARY KEY, account_id TEXT, manifest TEXT,
        raw INTEGER, stored INTEGER, chunks INTEGER, deduped INTEGER, codec TEXT, created_at INTEGER)""")


def store(account_id: str, file_id: str, data: bytes) -> dict:
    """Split, compress, upload only chunks this account has never stored, keep a manifest."""
    init(); init_refs()
    from .storage import client
    from . import config
    manifest, raw, stored, deduped = [], 0, 0, 0
    seen = set()
    for ch in _chunks(data):
        digest = hashlib.sha256(ch).hexdigest()
        packed = _compress(ch)
        manifest.append({"h": digest, "n": len(ch), "z": len(packed)})
        raw += len(ch)
        if digest in seen:
            deduped += 1
            continue
        seen.add(digest)
        known = db.one("SELECT 1 k FROM chunk_refs WHERE account_id=? AND hash=?", [account_id, digest])
        if known:
            deduped += 1
            continue
        client().put_object(Bucket=config.R2_BUCKET, Key=f"chunks/{account_id}/{digest}",
                            Body=packed, ContentType="application/octet-stream")
        db.run("INSERT INTO chunk_refs(account_id,hash,bytes,raw) VALUES(?,?,?,?)",
               [account_id, digest, len(packed), len(ch)])
        stored += len(packed)
    init()
    db.run("INSERT OR REPLACE INTO squeeze(file_id,account_id,manifest,raw,stored,chunks,deduped,codec,created_at) "
           "VALUES(?,?,?,?,?,?,?,?,?)",
           [file_id, account_id, json.dumps(manifest), raw, stored, len(manifest), deduped, CODEC, int(time.time())])
    return {"raw": raw, "stored": stored, "chunks": len(manifest), "deduped": deduped, "codec": CODEC}


def load(account_id: str, file_id: str) -> bytes | None:
    """Rebuild the original bytes from the manifest, in order."""
    from .storage import client
    from . import config
    row = db.one("SELECT manifest FROM squeeze WHERE file_id=? AND account_id=?", [file_id, account_id])
    if not row:
        return None
    out = io.BytesIO()
    for part in json.loads(row["manifest"]):
        obj = client().get_object(Bucket=config.R2_BUCKET, Key=f"chunks/{account_id}/{part['h']}")
        out.write(_decompress(obj["Body"].read()))
    return out.getvalue()


def stats(account_id: str) -> dict:
    init()
    r = db.one("""SELECT COUNT(*) files, COALESCE(SUM(raw),0) raw, COALESCE(SUM(stored),0) stored,
                  COALESCE(SUM(deduped),0) deduped, COALESCE(SUM(chunks),0) chunks
                  FROM squeeze WHERE account_id=?""", [account_id]) or {}
    raw, stored = int(r.get("raw") or 0), int(r.get("stored") or 0)
    return {"files": r.get("files", 0), "raw_bytes": raw, "stored_bytes": stored,
            "saved_bytes": max(0, raw - stored), "deduped_chunks": r.get("deduped", 0),
            "chunks": r.get("chunks", 0), "codec": CODEC,
            "ratio": round(raw / stored, 2) if stored else 0.0}


def init_refs():
    db.run("""CREATE TABLE IF NOT EXISTS chunk_refs(
        account_id TEXT, hash TEXT, bytes INTEGER, raw INTEGER, created_at INTEGER,
        PRIMARY KEY(account_id, hash))""")


# ── inline values (memory keys, small documents) ─────────────────
def pack_value(text: str) -> str:
    """Compress a stored value only when it is worth compressing, marked so it round-trips."""
    try:
        if len(text) < 2048:
            return text
        import zstandard as zstd
        blob = zstd.ZstdCompressor(level=19).compress(text.encode())
        if len(blob) >= len(text) * 0.9:
            return text
        import base64
        return "zsq:" + base64.b64encode(blob).decode()
    except Exception:
        return text


def unpack_value(text: str) -> str:
    try:
        if not isinstance(text, str) or not text.startswith("zsq:"):
            return text
        import base64, zstandard as zstd
        return zstd.ZstdDecompressor().decompress(base64.b64decode(text[4:])).decode()
    except Exception:
        return text
