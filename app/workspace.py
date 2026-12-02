"""Stew Sandbox: short code runs with a workspace that survives between runs.

Files live in object storage under ws/<account>/ and are restored into a fresh
temporary directory on every run, then written back. That gives a user a durable
home directory without paying for a machine that idles.
"""
import asyncio, os, resource, sys, tempfile, time

from . import config, storage

MAX_FILES = 300
MAX_BYTES = 5 * 1024 * 1024
LANGS = {"python": [sys.executable, "-I", "-S"], "javascript": ["node"], "bash": ["bash", "--noprofile", "--norc"]}
EXT = {"python": ".py", "javascript": ".js", "bash": ".sh"}


def _prefix(aid: str) -> str:
    return f"ws/{aid}/"


def list_files(aid: str) -> list[dict]:
    c = storage.client()
    out, token = [], None
    while True:
        kw = dict(Bucket=config.R2_BUCKET, Prefix=_prefix(aid))
        if token:
            kw["ContinuationToken"] = token
        r = c.list_objects_v2(**kw)
        for o in r.get("Contents", []):
            out.append({"path": o["Key"][len(_prefix(aid)):], "size": o["Size"],
                        "modified": int(o["LastModified"].timestamp())})
        if r.get("IsTruncated"):
            token = r.get("NextContinuationToken")
        else:
            break
    return sorted(out, key=lambda f: f["path"])[:MAX_FILES]


def restore(aid: str, d: str) -> int:
    n = 0
    for f in list_files(aid):
        if f["size"] > MAX_BYTES:
            continue
        p = os.path.join(d, f["path"])
        os.makedirs(os.path.dirname(p) or d, exist_ok=True)
        body = storage.client().get_object(Bucket=config.R2_BUCKET, Key=_prefix(aid) + f["path"])["Body"].read()
        with open(p, "wb") as fh:
            fh.write(body)
        n += 1
    return n


def save(aid: str, d: str) -> int:
    n = 0
    for root, _, files in os.walk(d):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, d).replace(os.sep, "/")
            if rel.startswith(".") or os.path.getsize(p) > MAX_BYTES:
                continue
            storage.client().upload_file(p, config.R2_BUCKET, _prefix(aid) + rel)
            n += 1
    return n


def delete(aid: str, path: str) -> dict:
    storage.client().delete_object(Bucket=config.R2_BUCKET, Key=_prefix(aid) + path.lstrip("/"))
    return {"deleted": path}


def _limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (5 * 1024 * 1024, 5 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))


async def run(aid: str, language: str, code: str, stdin: str = "", timeout: int = 8) -> dict:
    language = (language or "python").lower()
    if language not in LANGS:
        raise ValueError(f"Language must be one of {', '.join(LANGS)}")
    if len(code) > 50_000:
        raise ValueError("Code is limited to 50KB")
    timeout = max(1, min(int(timeout or 8), 15))
    started = time.time()
    with tempfile.TemporaryDirectory() as d:
        restored = restore(aid, d)
        main = os.path.join(d, "main" + EXT[language])
        with open(main, "w") as fh:
            fh.write(code)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": d, "TMPDIR": d, "LANG": "C.UTF-8"}
        try:
            p = await asyncio.create_subprocess_exec(
                *LANGS[language], main, cwd=d, env=env,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE, preexec_fn=_limits)
        except FileNotFoundError:
            raise ValueError(f"{language} is not installed on this node")
        try:
            out, err = await asyncio.wait_for(p.communicate((stdin or "").encode()), timeout)
            timed_out = False
        except asyncio.TimeoutError:
            p.kill()
            out, err = await p.communicate()
            timed_out = True
        saved = save(aid, d)
        return {"exit_code": p.returncode, "stdout": out.decode(errors="replace")[:20000],
                "stderr": err.decode(errors="replace")[:4000], "timed_out": timed_out,
                "ms": round((time.time() - started) * 1000), "restored": restored, "saved": saved,
                "files": list_files(aid)}
