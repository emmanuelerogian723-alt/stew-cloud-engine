"""Stew Vector: collections of text + embeddings, cosine search. Namespaced per account."""
import json, math, secrets
from . import db, ai

async def upsert(aid, collection, items: list[dict]):
    texts = [i["text"] for i in items]
    embs = await ai.embed(texts)
    for it, e in zip(items, embs):
        vid = it.get("id") or "vec_" + secrets.token_hex(5)
        db.run("INSERT OR REPLACE INTO vectors(id,account_id,collection,text,meta,emb) VALUES(?,?,?,?,?,?)",
               [vid, aid, collection, it["text"], json.dumps(it.get("meta", {})), json.dumps(e)])
    return len(items)

async def query(aid, collection, text, top_k=5):
    q = (await ai.embed([text]))[0]
    rows = db.rows("SELECT id,text,meta,emb FROM vectors WHERE account_id=? AND collection=? LIMIT 5000",
                   [aid, collection])
    scored = []
    stale = []
    for r in rows:
        e = json.loads(r["emb"])
        if len(e) != len(q):
            stale.append(r)
            continue
        scored.append((sum(a * b for a, b in zip(q, e)), r))
    if stale:  # embeddings from an older model: re-embed once so search stays honest
        from . import db as _db
        fresh = await ai.embed([r["text"] for r in stale])
        for r, e in zip(stale, fresh):
            _db.run("UPDATE vectors SET emb=? WHERE id=?", [json.dumps(e), r["id"]])
            scored.append((sum(a * b for a, b in zip(q, e)), r))
    scored.sort(key=lambda x: -x[0])
    return [{"id": r["id"], "score": round(s, 4), "text": r["text"], "meta": json.loads(r["meta"] or "{}")}
            for s, r in scored[:top_k]]

def collections(aid):
    return db.rows("SELECT collection name, COUNT(*) count FROM vectors WHERE account_id=? GROUP BY collection", [aid])
