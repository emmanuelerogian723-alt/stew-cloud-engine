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


def fetch(url: str, limit: int = 3) -> list[dict]:
    """Fetch code from a link. One file for blob URLs, a few files for a repo."""
    files = []
    u = url.strip()
    with httpx.Client(timeout=45, follow_redirects=True) as c:
        m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/?$", u)
        if m:
            api = f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/contents"
            r = c.get(api, headers={"Accept": "application/vnd.github+json"})
            if r.status_code == 200:
                for item in r.json():
                    if len(files) >= limit:
                        break
                    if item.get("type") != "file":
                        continue
                    if not re.search(r"\.(py|js|ts|tsx|jsx|go|rb|php|java|cs|rs|sh|sql|env|ya?ml|json)$",
                                     item.get("name", ""), re.I):
                        continue
                    raw = c.get(item["download_url"])
                    if raw.status_code == 200:
                        files.append({"path": item["path"], "content": raw.text[:MAX_CHARS]})
            elif r.status_code == 404:
                raise LookupError("Repository not found or private")
            else:
                raise RuntimeError(f"Host refused the request ({r.status_code})")
        else:
            raw = c.get(_raw(u))
            if raw.status_code != 200:
                raise LookupError(f"Could not fetch that link ({raw.status_code})")
            path = u.rstrip("/").split("/")[-1] or "link"
            files.append({"path": path, "content": raw.text[:MAX_CHARS]})
    if not files:
        raise LookupError("No readable source files at that link")
    return files
