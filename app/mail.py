"""Stew Mail: welcome, product and marketing email through Resend."""
import os, httpx
from . import config

API = "https://api.resend.com/emails"
DEFAULT_FROM = os.environ.get("RESEND_FROM", "Stew Cloud <onboarding@resend.dev>")

async def send(to, subject, html, sender=None, reply_to=None):
    if not config.RESEND_KEY:
        return {"skipped": "RESEND_API_KEY not set"}
    payload = {"from": sender or DEFAULT_FROM,
               "to": [to] if isinstance(to, str) else list(to),
               "subject": subject, "html": html}
    if reply_to:
        payload["reply_to"] = reply_to
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.post(API, headers={"Authorization": f"Bearer {config.RESEND_KEY}"}, json=payload)
        try:
            body = r.json()
        except Exception:
            body = r.text[:300]
        if r.status_code >= 400:
            print("MAIL_FAIL", r.status_code, str(body)[:200])
        return {"status": r.status_code, "body": body}


def _shell(title: str, inner: str) -> str:
    return f"""<!doctype html><html><body style="margin:0;background:#07090d;font-family:Inter,-apple-system,Segoe UI,sans-serif;color:#e8eef5">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#07090d;padding:32px 12px"><tr><td align="center">
<table width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#0d1219;border:1px solid #1b2430;border-radius:16px;overflow:hidden">
<tr><td style="padding:26px 30px;border-bottom:1px solid #1b2430">
  <span style="display:inline-block;width:26px;height:26px;border-radius:8px;background:linear-gradient(135deg,#2be38b,#0a7a4a);vertical-align:middle"></span>
  <span style="font-size:17px;font-weight:700;letter-spacing:-.01em;margin-left:10px;vertical-align:middle">Stew Cloud</span>
</td></tr>
<tr><td style="padding:30px">
  <h1 style="margin:0 0 14px;font-size:22px;letter-spacing:-.02em;color:#fff">{title}</h1>
  {inner}
</td></tr>
<tr><td style="padding:20px 30px;border-top:1px solid #1b2430;color:#7d8b9c;font-size:12px">
  Stew Cloud, a MUTYINT product. Lagos, Nigeria.<br>
  <a href="https://stew-cloud.vercel.app/privacy" style="color:#2be38b;text-decoration:none">Privacy</a> ·
  <a href="https://stew-cloud.vercel.app/console" style="color:#2be38b;text-decoration:none">Console</a>
</td></tr></table></td></tr></table></body></html>"""


def welcome(name: str, email: str) -> str:
    first = (name or email.split("@")[0]).split(" ")[0]
    inner = f"""
  <p style="margin:0 0 16px;color:#b3c1cf;font-size:15px;line-height:1.6">Hi {first}, your Stew Cloud account is live.
  One key now covers storage, database, memory, vector search, jobs, AI, compute and network.</p>
  <p style="margin:0 0 10px;color:#8a9aab;font-size:13px">Your first steps</p>
  <ol style="margin:0 0 22px;padding-left:18px;color:#b3c1cf;font-size:14px;line-height:1.9">
    <li>Open the console and copy your key</li>
    <li>Enable the products you want, they are all off until you turn them on</li>
    <li>Call any endpoint with <code style="color:#2be38b">Authorization: Bearer YOUR_KEY</code></li>
  </ol>
  <a href="https://stew-cloud.vercel.app/console" style="display:inline-block;background:#2be38b;color:#04140c;font-weight:700;padding:13px 22px;border-radius:11px;text-decoration:none;font-size:14px">Open your console</a>
  <p style="margin:22px 0 0;color:#7d8b9c;font-size:12.5px;line-height:1.6">Free plan, no card, no expiry. Reply to this mail if anything blocks you.</p>"""
    return _shell(f"Welcome aboard, {first}.", inner)


def product_enabled(name: str, email: str, product: str, endpoint: str) -> str:
    inner = f"""
  <p style="margin:0 0 16px;color:#b3c1cf;font-size:15px;line-height:1.6">{product} is now switched on for your account.</p>
  <p style="margin:0 0 20px;color:#8a9aab;font-size:13px">Try it from your terminal:</p>
  <pre style="margin:0 0 22px;background:#07090d;border:1px solid #1b2430;border-radius:10px;padding:14px;color:#9ff7cf;font-size:12.5px;overflow:auto">curl -X POST https://stew-cloud.vercel.app/api{endpoint} \\
  -H "Authorization: Bearer $STEW_KEY" \\
  -H "Content-Type: application/json"</pre>
  <a href="https://stew-cloud.vercel.app/console" style="display:inline-block;background:#2be38b;color:#04140c;font-weight:700;padding:13px 22px;border-radius:11px;text-decoration:none;font-size:14px">Open the console</a>"""
    return _shell(f"{product} is live", inner)


def marketing(name: str, email: str, title: str, body_html: str, cta_label: str = "Open Stew Cloud",
              cta_url: str = "https://stew-cloud.vercel.app") -> str:
    first = (name or email.split("@")[0]).split(" ")[0]
    inner = f"""
  <p style="margin:0 0 16px;color:#b3c1cf;font-size:15px;line-height:1.6">Hi {first},</p>
  <div style="color:#b3c1cf;font-size:15px;line-height:1.7">{body_html}</div>
  <p style="margin:24px 0 0"><a href="{cta_url}" style="display:inline-block;background:#2be38b;color:#04140c;font-weight:700;padding:13px 22px;border-radius:11px;text-decoration:none;font-size:14px">{cta_label}</a></p>
  <p style="margin:26px 0 0;color:#66748a;font-size:11.5px;line-height:1.6">You get these because you created a Stew Cloud account. Turn them off any time in the console under Settings.</p>"""
    return _shell(title, inner)
