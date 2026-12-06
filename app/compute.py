"""Stew Compute: run short code snippets in an isolated subprocess with hard CPU, memory and time limits."""
import asyncio, os, resource, shutil, sys, tempfile, textwrap

LANGS = {"python": [sys.executable, "-I", "-S"], "javascript": ["node", "--max-old-space-size=192", "--v8-pool-size=0"], "bash": ["bash", "--noprofile", "--norc"]}
EXT = {"python": ".py", "javascript": ".js", "bash": ".sh"}

def _limits(language: str = "python"):
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    # V8 reserves a huge virtual range at startup, so RLIMIT_AS kills it instantly.
    # JavaScript is capped by --max-old-space-size instead, python by RLIMIT_AS.
    if language == "javascript":
        procs = None  # node spawns its own threads; capping them aborts the process
    else:
        procs = 32
        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024))
    if procs:
        resource.setrlimit(resource.RLIMIT_NPROC, (procs, procs))

async def run(language: str, code: str, stdin: str = "", timeout: int = 8, network: bool = True) -> dict:
    language = language.lower()
    if language not in LANGS: raise ValueError(f"Language must be one of {', '.join(LANGS)}")
    if len(code) > 50_000: raise ValueError("Code is limited to 50KB")
    timeout = max(1, min(int(timeout), 15))
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "main" + EXT[language])
        open(path, "w").write(code)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": d, "TMPDIR": d, "LANG": "C.UTF-8",
               "UV_THREADPOOL_SIZE": "1", "NODE_OPTIONS": "--max-old-space-size=192"}
        cmd = list(LANGS[language])
        blocked = False
        if not network:
            if not shutil.which("unshare"):
                raise ValueError("This node cannot block egress yet. Call with network=true.")
            cmd = ["unshare", "-n", "--"] + cmd + [path]
            blocked = True
        else:
            cmd = cmd + [path]
        try:
            p = await asyncio.create_subprocess_exec(*cmd, cwd=d, env=env,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                preexec_fn=lambda: _limits(language))
        except FileNotFoundError:
            raise ValueError(f"{language} is not installed on this node")
        try:
            out, err = await asyncio.wait_for(p.communicate(stdin.encode()), timeout)
            if blocked and b"unshare failed" in err:
                raise ValueError("This node cannot block egress yet. Call with network=true.")
            return {"exit_code": p.returncode, "stdout": out.decode(errors="replace")[:20000],
                    "stderr": err.decode(errors="replace")[:8000], "timed_out": False,
                    "egress": "blocked" if blocked else "open"}
        except asyncio.TimeoutError:
            p.kill()
            return {"exit_code": -9, "stdout": "", "stderr": f"Killed after {timeout}s", "timed_out": True}
