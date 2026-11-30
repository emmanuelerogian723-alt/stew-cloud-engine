"""Paystack: hosted checkout for plan upgrades, signed webhook to activate them."""
import hmac, hashlib, json, time, httpx
from . import config, db, plans

API = "https://api.paystack.co"
def _h(): return {"Authorization": f"Bearer {config.PAYSTACK_KEY}", "Content-Type": "application/json"}

async def checkout(account: dict, plan_id: str, annual: bool = False) -> dict:
    p = plans.PLANS.get(plan_id)
    if not p or p["price_ngn"] == 0:
        raise ValueError("Pick a paid plan: builder, startup or scale")
    amount = p["price_ngn"] * (10 if annual else 1)       # annual = 10 months, 2 free
    ref = f"stew_{account['aid'][4:]}_{int(time.time())}"
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.post(f"{API}/transaction/initialize", headers=_h(), json={
            "email": account["email"], "amount": amount * 100, "currency": "NGN", "reference": ref,
            "callback_url": f"{config.SITE_URL}/dashboard?paid=1",
            "metadata": {"account_id": account["aid"], "plan": plan_id, "annual": annual}})
        d = r.json()
    if not d.get("status"):
        raise RuntimeError(d.get("message", "Paystack refused the request"))
    return {"checkout_url": d["data"]["authorization_url"], "reference": ref,
            "amount_ngn": amount, "plan": plan_id}

def verify_signature(body: bytes, sig: str) -> bool:
    mac = hmac.new(config.PAYSTACK_KEY.encode(), body, hashlib.sha512).hexdigest()
    return hmac.compare_digest(mac, sig or "")

async def activate(ref: str) -> dict | None:
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.get(f"{API}/transaction/verify/{ref}", headers=_h())
        d = r.json()
    if not d.get("status") or d["data"].get("status") != "success":
        return None
    meta = d["data"].get("metadata") or {}
    aid, plan = meta.get("account_id"), meta.get("plan")
    if not aid or plan not in plans.PLANS: return None
    days = 365 if meta.get("annual") else 30
    db.run("UPDATE accounts SET plan=? WHERE id=?", [plan, aid])
    db.run("INSERT OR REPLACE INTO kv(account_id,k,v,expires) VALUES(?,?,?,?)",
           [aid, "__plan_expires", json.dumps(int(time.time()) + days * 86400), None])
    return {"account_id": aid, "plan": plan, "paid_ngn": d["data"]["amount"] / 100}
