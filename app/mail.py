import httpx
from . import config
async def send(to, subject, html, sender="Stew Cloud <onboarding@resend.dev>"):
    if not config.RESEND_KEY: return {"skipped": "RESEND_API_KEY not set"}
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.post("https://api.resend.com/emails", headers={"Authorization": f"Bearer {config.RESEND_KEY}"},
                         json={"from": sender, "to": [to] if isinstance(to, str) else to, "subject": subject, "html": html})
        return {"status": r.status_code, "body": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text[:200]}
