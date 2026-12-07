"""Stew Guard AI: the security reviewer behind the scans.

Static scanners catch known patterns. This layer sends code to a strong model
with a fixed rubric and returns findings a person can act on. Every finding must
quote the line it refers to, so the model cannot invent one quietly.

Backed by OpenRouter so the model can be swapped without a code change.
"""
import json, re, time
import httpx
from . import config

OPENROUTER = "https://openrouter.ai/api/v1"
CHAIN = [
    "anthropic/claude-sonnet-5.5",
    "deepseek/deepseek-v4.1-flash-1017",
    "qwen/qwen3.8-max-prime",
]
MAX_CHARS = 24000

SYSTEM = """You are Stew Guard, a senior application security reviewer.
Read the code and report only real, exploitable problems. Rules:
- Quote the exact line for every finding in "evidence". If you cannot quote it, do not report it.
- Do not report style, naming, or formatting. Security only.
- Severity must be one of critical, high, medium, low.
- Give a concrete fix, not advice.
- If the code is clean, return an empty findings list and say so.
Return STRICT JSON only, no markdown:
{"summary": "one or two sentences",
 "score": 0-100 where 100 is safe,
 "findings": [{"title": "...", "severity": "high", "line": 12,
   "evidence": "the exact line", "why": "how it is exploited",
   "fix": "the change to make", "cwe": "CWE-89"}]}"""


def key() -> str:
    return getattr(config, "OPENROUTER_KEY", "") or ""


def available() -> bool:
    return bool(key())


def _parse(txt: str) -> dict:
    txt = (txt or "").strip()
    if txt.startswith("```"):
        txt = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", txt).strip()
    start, end = txt.find("{"), txt.rfind("}")
    if start >= 0 and end > start:
        txt = txt[start:end + 1]
    d = json.loads(txt)
    out = []
    for f in d.get("findings") or []:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "medium").lower()
        if sev not in ("critical", "high", "medium", "low"):
            sev = "medium"
        out.append({
            "title": str(f.get("title") or "")[:160],
            "severity": sev,
            "line": f.get("line"),
            "evidence": str(f.get("evidence") or "")[:400],
            "why": str(f.get("why") or "")[:600],
            "fix": str(f.get("fix") or "")[:600],
            "cwe": str(f.get("cwe") or "")[:40],
        })
    score = d.get("score")
    try:
        score = max(0, min(100, int(score)))
    except Exception:
        score = None
    return {"summary": str(d.get("summary") or "")[:600], "score": score, "findings": out}


def review(code: str, name: str = "snippet", language: str = "") -> dict:
    """Send code to the strongest available model and return structured findings."""
    if not available():
        raise RuntimeError("No AI key is configured for Stew Guard")
    code = (code or "").strip()
    if not code:
        raise ValueError("Nothing to review")
    truncated = len(code) > MAX_CHARS
    body_code = code[:MAX_CHARS]
    user = f"File: {name}\nLanguage: {language or 'unknown'}\n\n```\n{body_code}\n```"
    errors = []
    with httpx.Client(timeout=90) as c:
        for model in CHAIN:
            try:
                r = c.post(f"{OPENROUTER}/chat/completions",
                           headers={"Authorization": f"Bearer {key()}",
                                    "HTTP-Referer": "https://stew-cloud.vercel.app",
                                    "X-Title": "Stew Guard"},
                           json={"model": model, "temperature": 0,
                                 "messages": [{"role": "system", "content": SYSTEM},
                                              {"role": "user", "content": user}],
                                 "response_format": {"type": "json_object"}})
                if r.status_code != 200:
                    errors.append(f"{model}: {r.status_code}")
                    continue
                txt = (r.json().get("choices") or [{}])[0].get("message", {}).get("content", "")
                out = _parse(txt)
                out.update({"ok": True, "model": model, "name": name,
                            "scanned_chars": len(body_code), "truncated": truncated})
                return out
            except Exception as e:
                errors.append(f"{model}: {type(e).__name__}")
    raise RuntimeError("No model answered: " + "; ".join(errors[-3:]))


def _raw(url: str) -> str:
    """Turn a browse URL into the raw file URL for the common hosts."""
    u = url.strip()
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/blob/(.+)", u)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"
    m = re.match(r"https?://gitlab\.com/(.+?)/-/blob/(.+)", u)
    if m:
        return f"https://gitlab.com/{m.group(1)}/-/raw/{m.group(2)}"
    return u


UA = "StewGuard/1.0 (+https://stew-cloud.vercel.app)"
SRC = re.compile(r"\.(py|js|mjs|cjs|ts|tsx|jsx|go|rb|php|java|kt|cs|rs|sh|bash|sql|ya?ml|toml|env|ini|conf|tf)$", re.I)
SKIP = ("node_modules/", "vendor/", "dist/", "build/", ".git/", "package-lock", "yarn.lock", "min.js")


def _gh_headers() -> dict:
    h = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    tok = (getattr(config, "GITHUB_TOKEN", "") or getattr(config, "GITHUB_TOKEN_2", ""))
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def _pick(paths: list, limit: int) -> list:
    good = [p for p in paths if SRC.search(p) and not any(k in p for k in SKIP)]
    # entrypoints and shallow files first, so a review sees the code that matters
    good.sort(key=lambda p: (p.count("/"), 0 if any(p.startswith(d) for d in ("app/", "src/", "lib/", "server/", "api/")) else 1, len(p)))
    return good[:limit]


def _github_files(c, owner, repo, limit, ref="", subpath=""):
    meta = c.get(f"https://api.github.com/repos/{owner}/{repo}", headers=_gh_headers())
    if meta.status_code == 404:
        raise LookupError("That repository is not public or does not exist")
    if meta.status_code == 403:
        raise LookupError("GitHub rate limited this request. Add a GitHub token to raise the limit.")
    ref = ref or (meta.json().get("default_branch") or "main") if meta.status_code == 200 else (ref or "main")
    tree = c.get(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{ref}?recursive=1", headers=_gh_headers())
    if tree.status_code == 403:
        raise LookupError("GitHub rate limited this request. Add a GitHub token to raise the limit.")
    if tree.status_code != 200:
        raise LookupError(f"Could not read that repository ({tree.status_code})")
    paths = [t["path"] for t in tree.json().get("tree", []) if t.get("type") == "blob"]
    if subpath:
        paths = [p for p in paths if p.startswith(subpath.strip("/") + "/")] or paths
    picked = _pick(paths, limit)
    files = []
    for path in picked:
        raw = c.get(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}")
        if raw.status_code == 200:
            files.append({"path": path, "content": raw.text[:MAX_CHARS]})
    return files


def _gitlab_files(c, proj, limit, ref="", subpath=""):
    import urllib.parse
    pid = urllib.parse.quote_plus(proj)
    if not ref:
        meta = c.get(f"https://gitlab.com/api/v4/projects/{pid}")
        ref = (meta.json().get("default_branch") if meta.status_code == 200 else "") or "main"
    paths = []
    for page in (1, 2, 3, 4):
        tree = c.get(f"https://gitlab.com/api/v4/projects/{pid}/repository/tree"
                     f"?recursive=true&per_page=100&page={page}&ref={ref}")
        if tree.status_code == 404:
            raise LookupError("That GitLab project is not public or does not exist")
        if tree.status_code != 200:
            raise LookupError(f"Could not read that GitLab project ({tree.status_code})")
        batch = tree.json()
        if not isinstance(batch, list) or not batch:
            break
        paths += [t["path"] for t in batch if t.get("type") == "blob"]
        if len(batch) < 100 or len(paths) > 600:
            break
    if subpath:
        paths = [p for p in paths if p.startswith(subpath.strip("/") + "/")] or paths
    files = []
    for path in _pick(paths, limit):
        raw = c.get(f"https://gitlab.com/{proj}/-/raw/{ref}/{path}")
        if raw.status_code == 200:
            files.append({"path": path, "content": raw.text[:MAX_CHARS]})
    return files


def fetch(url: str, limit: int = 3) -> list[dict]:
    """Fetch code from a link: a single file, or the source files of a repo."""
    u = url.strip()
    files = []
    with httpx.Client(timeout=45, follow_redirects=True, headers={"User-Agent": UA}) as c:
        m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.+)", u)
        if m:
            raw = c.get(f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}/{m.group(4)}")
            if raw.status_code != 200:
                raise LookupError(f"Could not fetch that file ({raw.status_code})")
            return [{"path": m.group(4), "content": raw.text[:MAX_CHARS]}]

        m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/tree/([^/]+)(/.*)?$", u)
        if m:
            files = _github_files(c, m.group(1), m.group(2), limit, m.group(3), (m.group(4) or "").strip("/"))
        else:
            m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/?$", u)
            if m:
                files = _github_files(c, m.group(1), m.group(2), limit)

        if not files:
            m = re.match(r"https?://gitlab\.com/(.+?)/-/blob/([^/]+)/(.+)", u)
            if m:
                raw = c.get(f"https://gitlab.com/{m.group(1)}/-/raw/{m.group(2)}/{m.group(3)}")
                if raw.status_code != 200:
                    raise LookupError(f"Could not fetch that file ({raw.status_code})")
                return [{"path": m.group(3), "content": raw.text[:MAX_CHARS]}]

            m = re.match(r"https?://gitlab\.com/(.+?)/-/tree/([^/]+)(/.*)?$", u)
            if m:
                files = _gitlab_files(c, m.group(1), limit, m.group(2), (m.group(3) or "").strip("/"))
            else:
                m = re.match(r"https?://gitlab\.com/([^/]+/[^/]+)/?$", u)
                if m:
                    files = _gitlab_files(c, m.group(1), limit)

        if not files and not re.match(r"https?://(www\.)?(github|gitlab)\.com/", u):
            raw = c.get(_raw(u))
            if raw.status_code != 200:
                raise LookupError(f"Could not fetch that link ({raw.status_code})")
            path = u.rstrip("/").split("/")[-1] or "link"
            files = [{"path": path, "content": raw.text[:MAX_CHARS]}]

    if not files:
        raise LookupError("No readable source files at that link")
    return files


