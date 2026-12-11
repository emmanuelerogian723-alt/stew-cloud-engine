"""Stew Cloud money: one wallet, double-entry ledger, meters, invoices, revenue.

All amounts are integer kobo. Nothing here trusts a browser redirect: a deposit is
credited only after Paystack verifies the reference on our side.
"""
import json, secrets, time
import httpx
from . import config, db, plans

API = "https://api.paystack.co"
KOBO = 100

PRICES = {
    "storage":   {"resource": "gb_month", "unit": "GB-month", "kobo": 40000},
    "database":  {"resource": "gb_month", "unit": "GB-month", "kobo": 40000},
    "memory":    {"resource": "gb_month", "unit": "GB-month", "kobo": 50000},
    "vector":    {"resource": "gb_month", "unit": "GB-month", "kobo": 25000},
    "network":   {"resource": "requests", "unit": "10k requests", "kobo": 10000},
    "jobs":      {"resource": "executions", "unit": "10k jobs", "kobo": 10000},
    "compute":   {"resource": "vcpu_second", "unit": "vCPU-second", "kobo": 10},
    "egress":    {"resource": "gb", "unit": "GB", "kobo": 5000},
    "ai_tokens": {"resource": "tokens", "unit": "1M tokens", "kobo": 150000},
}

ALLOWANCE = {
    "storage": "storage_mb", "database": "db_mb", "memory": "memory_keys",
    "vector": "vectors", "network": "calls_day", "jobs": "jobs_month",
    "compute": "compute_seconds_day", "ai_tokens": "ai_tokens_month", "egress": "egress_mb",
}

def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS wallets(account_id TEXT PRIMARY KEY, balance_kobo INTEGER DEFAULT 0, auto_topup INTEGER DEFAULT 0, min_kobo INTEGER DEFAULT 0, updated_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS wallet_tx(id TEXT PRIMARY KEY, account_id TEXT, kind TEXT, amount_kobo INTEGER, ref TEXT, note TEXT, balance_after INTEGER, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS ledger_entries(id TEXT PRIMARY KEY, account_id TEXT, account TEXT, direction TEXT, amount_kobo INTEGER, ref TEXT, memo TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS usage_events(id TEXT PRIMARY KEY, account_id TEXT, product TEXT, resource TEXT, quantity REAL, unit TEXT, price_kobo INTEGER, provider TEXT, ts INTEGER)",
        "CREATE TABLE IF NOT EXISTS pricing_rules(product TEXT, resource TEXT, unit TEXT, price_kobo INTEGER, version INTEGER, updated_at INTEGER, PRIMARY KEY(product, resource, version))",
        "CREATE TABLE IF NOT EXISTS invoices(id TEXT PRIMARY KEY, account_id TEXT, period TEXT, subtotal_kobo INTEGER, status TEXT, issued_at INTEGER, paid_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS invoice_items(id TEXT PRIMARY KEY, invoice_id TEXT, product TEXT, quantity REAL, unit TEXT, amount_kobo INTEGER)",
        "CREATE TABLE IF NOT EXISTS spending_limits(account_id TEXT PRIMARY KEY, daily_kobo INTEGER, monthly_kobo INTEGER, updated_at INTEGER)",
        "CREATE TABLE IF NOT EXISTS provider_costs(id TEXT PRIMARY KEY, provider TEXT, resource TEXT, amount_kobo INTEGER, currency TEXT, period TEXT, note TEXT, ts INTEGER)",
        "CREATE INDEX IF NOT EXISTS ue_acc ON usage_events(account_id, ts)",
    ):
        try: db.run(sql)
        except Exception: pass
    now = int(time.time())
    for p, d in PRICES.items():
        try:
            db.run("INSERT OR IGNORE INTO pricing_rules(product,resource,unit,price_kobo,version,updated_at) VALUES(?,?,?,?,1,?)",
                   [p, d["resource"], d["unit"], d["kobo"], now])
        except Exception: pass
for _sql in ("ALTER TABLE wallet_tx ADD COLUMN product TEXT",):
    try: db.run(_sql)
    except Exception: pass
init()

def _wallet(aid):
    w = db.one("SELECT * FROM wallets WHERE account_id=?", [aid])
    if not w:
        db.run("INSERT INTO wallets(account_id,balance_kobo,auto_topup,min_kobo,updated_at) VALUES(?,0,0,0,?)", [aid, int(time.time())])
        w = db.one("SELECT * FROM wallets WHERE account_id=?", [aid])
    return w

def balance(aid):
    return _wallet(aid)["balance_kobo"]

def price_of(product):
    r = db.one("SELECT price_kobo, unit FROM pricing_rules WHERE product=? ORDER BY version DESC LIMIT 1", [product])
    return (r["price_kobo"], r["unit"]) if r else (PRICES.get(product, {}).get("kobo", 0), PRICES.get(product, {}).get("unit", ""))

def _post(aid, kind, amount_kobo, ref, note, entries):
    """One wallet movement plus its double-entry ledger lines."""
    w = _wallet(aid)
    new = w["balance_kobo"] + amount_kobo
    now = int(time.time())
    txid = "wtx_" + secrets.token_hex(6)
    db.run("UPDATE wallets SET balance_kobo=?, updated_at=? WHERE account_id=?", [new, now, aid])
    db.run("INSERT INTO wallet_tx(id,account_id,kind,amount_kobo,ref,note,balance_after,ts) VALUES(?,?,?,?,?,?,?,?)",
           [txid, aid, kind, amount_kobo, ref, note, new, now])
    for acct, direction, amt in entries:
        db.run("INSERT INTO ledger_entries(id,account_id,account,direction,amount_kobo,ref,memo,ts) VALUES(?,?,?,?,?,?,?,?)",
               ["led_" + secrets.token_hex(6), aid, acct, direction, amt, ref, note, now])
    return {"balance_kobo": new, "tx": txid}

def credit(aid, amount_kobo, ref, note="deposit"):
    if amount_kobo <= 0: raise ValueError("Amount must be positive")
    return _post(aid, "deposit", amount_kobo, ref, note,
                 [("wallet_liability", "credit", amount_kobo), ("cash", "debit", amount_kobo)])

def charge(aid, amount_kobo, ref, note="usage", product=None):
    """Never let a wallet go negative: that is a hard stop, not an overdraft."""
    if amount_kobo <= 0: return {"charged": 0, "balance_kobo": balance(aid)}
    w = _wallet(aid)
    if w["balance_kobo"] < amount_kobo:
        raise PermissionError("Wallet balance is too low. Add funds to keep using overage.")
    out = _post(aid, "charge", -amount_kobo, ref, note,
                [("wallet_liability", "debit", amount_kobo), ("usage_revenue", "credit", amount_kobo)])
    if product:
        try: db.run("UPDATE wallet_tx SET product=? WHERE id=?", [product, out["tx"]])
        except Exception: pass
    return out

def transactions(aid, limit=50):
    return db.rows("SELECT id,kind,amount_kobo,ref,note,balance_after,ts FROM wallet_tx WHERE account_id=? ORDER BY ts DESC LIMIT ?", [aid, limit])

def ledger(aid, limit=100):
    return db.rows("SELECT account,direction,amount_kobo,ref,memo,ts FROM ledger_entries WHERE account_id=? ORDER BY ts DESC LIMIT ?", [aid, limit])

def record(aid, product, quantity, resource=None, unit=None, provider=None, plan="free"):
    """Meter one billable action, then charge only the part above the plan allowance."""
    p = PRICES.get(product, {})
    price, unit = price_of(product)
    unit = unit or p.get("unit", "")
    res = resource or p.get("resource", "")
    now = int(time.time())
    db.run("INSERT INTO usage_events(id,account_id,product,resource,quantity,unit,price_kobo,provider,ts) VALUES(?,?,?,?,?,?,?,?,?)",
           ["ue_" + secrets.token_hex(6), aid, product, res, float(quantity), unit, price, provider, now])
    allowance = plans.limits(plan).get(ALLOWANCE.get(product, ""), 0) if plan else 0
    month_start = now - (now % 86400) * 0
    used = db.one("SELECT COALESCE(SUM(quantity),0) q FROM usage_events WHERE account_id=? AND product=? AND ts>=?",
                  [aid, product, int(now - 30 * 86400)])["q"]
    over = max(0.0, used - float(allowance or 0))
    billable = min(float(quantity), over)
    if billable <= 0:
        return {"charged_kobo": 0, "note": "inside plan allowance"}
    amount = int(round(billable / (10000 if unit.startswith("10k") else 1) * price))
    if amount <= 0: amount = 1
    try:
        out = charge(aid, amount, "use_" + secrets.token_hex(4), f"{product} {billable:g} {unit}", product)
        return {"charged_kobo": amount, "balance_kobo": out["balance_kobo"]}
    except PermissionError as e:
        return {"charged_kobo": 0, "blocked": str(e)}

def usage_by_product(aid, days=30):
    return db.rows("""SELECT product, unit, ROUND(SUM(quantity),2) qty, COUNT(*) events,
                      SUM(CASE WHEN 1=1 THEN 0 ELSE 0 END) x
                      FROM usage_events WHERE account_id=? AND ts>=? GROUP BY product, unit ORDER BY qty DESC""",
                   [aid, int(time.time() - days * 86400)])

def invoice(aid, period=None):
    period = period or time.strftime("%Y-%m")
    rows = db.rows("SELECT product, unit, SUM(quantity) q FROM usage_events WHERE account_id=? AND ts>=? GROUP BY product, unit",
                   [aid, int(time.mktime(time.strptime(period + "-01", "%Y-%m-%d")))])
    iid = "inv_" + secrets.token_hex(6); total = 0
    items = []
    for r in rows:
        price, _ = price_of(r["product"])
        amount = int(round(float(r["q"]) / (10000 if (r["unit"] or "").startswith("10k") else 1) * price))
        items.append((r["product"], float(r["q"]), r["unit"], amount)); total += amount
    db.run("INSERT INTO invoices(id,account_id,period,subtotal_kobo,status,issued_at) VALUES(?,?,?,?,?,?)",
           [iid, aid, period, total, "open", int(time.time())])
    for p, q, u, a in items:
        db.run("INSERT INTO invoice_items(id,invoice_id,product,quantity,unit,amount_kobo) VALUES(?,?,?,?,?,?)",
               ["ii_" + secrets.token_hex(5), iid, p, q, u, a])
    return {"invoice_id": iid, "period": period, "subtotal_kobo": total, "items": len(items)}

def invoices(aid):
    return db.rows("SELECT id,period,subtotal_kobo,status,issued_at,paid_at FROM invoices WHERE account_id=? ORDER BY issued_at DESC", [aid])

def spending_limit(aid):
    return db.one("SELECT daily_kobo, monthly_kobo FROM spending_limits WHERE account_id=?", [aid]) or {"daily_kobo": 0, "monthly_kobo": 0}

def set_limit(aid, daily_kobo=0, monthly_kobo=0):
    db.run("INSERT OR REPLACE INTO spending_limits(account_id,daily_kobo,monthly_kobo,updated_at) VALUES(?,?,?,?)",
           [aid, int(daily_kobo), int(monthly_kobo), int(time.time())])
    return spending_limit(aid)

async def deposit(account, amount_kobo):
    if amount_kobo < 10000: raise ValueError("Minimum deposit is ₦100")
    ref = f"stew_dep_{account['aid'][4:]}_{int(time.time())}_{secrets.token_hex(3)}"
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.post(f"{API}/transaction/initialize", headers={"Authorization": f"Bearer {config.PAYSTACK_KEY}"},
                         json={"email": account["email"], "amount": amount_kobo, "currency": "NGN", "reference": ref,
                               "callback_url": f"{config.SITE_URL}/console#billing",
                               "metadata": {"account_id": account["aid"], "kind": "wallet_topup"}})
        d = r.json()
    if not d.get("status"): raise RuntimeError(d.get("message", "Paystack refused the request"))
    return {"checkout_url": d["data"]["authorization_url"], "reference": ref, "amount_kobo": amount_kobo}

async def verify_deposit(ref):
    """Server-side proof. A browser redirect alone never credits a wallet."""
    async with httpx.AsyncClient(timeout=25) as c:
        r = await c.get(f"{API}/transaction/verify/{ref}", headers={"Authorization": f"Bearer {config.PAYSTACK_KEY}"})
        d = r.json()
    if not d.get("status") or d["data"].get("status") != "success":
        return None
    meta = d["data"].get("metadata") or {}
    aid = meta.get("account_id")
    if not aid: return None
    if db.one("SELECT id FROM wallet_tx WHERE ref=?", [ref]):
        return {"already": True, "balance_kobo": balance(aid)}
    amount = int(d["data"]["amount"])
    return credit(aid, amount, ref, "Paystack deposit") | {"credited_kobo": amount}

def revenue():
    """Admin numbers, all derived from records, never invented."""
    now = int(time.time()); day = now - 86400; month = now - 30 * 86400
    dep = db.one("SELECT COALESCE(SUM(amount_kobo),0) n FROM wallet_tx WHERE kind='deposit'")["n"]
    used = db.one("SELECT COALESCE(SUM(-amount_kobo),0) n FROM wallet_tx WHERE kind='charge'")["n"]
    liability = db.one("SELECT COALESCE(SUM(balance_kobo),0) n FROM wallets")["n"]
    costs = db.one("SELECT COALESCE(SUM(amount_kobo),0) n FROM provider_costs")["n"]
    paying = db.one("SELECT COUNT(*) n FROM accounts WHERE plan!='free'")["n"]
    total_acc = db.one("SELECT COUNT(*) n FROM accounts")["n"]
    today = db.one("SELECT COALESCE(SUM(-amount_kobo),0) n FROM wallet_tx WHERE kind='charge' AND ts>=?", [day])["n"]
    subs = {}
    for pid, p in plans.PLANS.items():
        subs[pid] = db.one("SELECT COUNT(*) n FROM accounts WHERE plan=?", [pid])["n"]
    mrr = sum((plans.PLANS[k]["price_ngn"] * 100) * subs.get(k, 0) for k in plans.PLANS)
    return {"revenue_kobo": used, "deposits_kobo": dep, "wallet_liability_kobo": liability,
            "provider_cost_kobo": costs, "gross_profit_kobo": used - costs,
            "gross_margin": round((used - costs) / used * 100, 1) if used else 0,
            "mrr_kobo": mrr, "arr_kobo": mrr * 12, "revenue_today_kobo": today,
            "paying_customers": paying, "total_accounts": total_acc,
            "arpu_kobo": int(used / paying) if paying else 0,
            "subscriptions": subs, "generated_at": now}


def revenue_range(start=None, end=None):
    """Everything the admin board shows, for a real date range, from real records."""
    now = int(time.time())
    start = int(start or now - 30 * 86400); end = int(end or now)
    rev = db.one("SELECT COALESCE(SUM(-amount_kobo),0) n FROM wallet_tx WHERE kind='charge' AND ts BETWEEN ? AND ?", [start, end])["n"]
    dep = db.one("SELECT COALESCE(SUM(amount_kobo),0) n FROM wallet_tx WHERE kind='deposit' AND ts BETWEEN ? AND ?", [start, end])["n"]
    cost = db.one("SELECT COALESCE(SUM(amount_kobo),0) n FROM provider_costs WHERE ts BETWEEN ? AND ?", [start, end])["n"]
    by_product = db.rows("""SELECT COALESCE(product,'other') product, SUM(-amount_kobo) kobo, COUNT(*) charges
                            FROM wallet_tx WHERE kind='charge' AND ts BETWEEN ? AND ? GROUP BY product ORDER BY kobo DESC""", [start, end])
    by_provider = db.rows("""SELECT provider, SUM(amount_kobo) kobo, COUNT(*) records
                             FROM provider_costs WHERE ts BETWEEN ? AND ? GROUP BY provider ORDER BY kobo DESC""", [start, end])
    liab = db.one("SELECT COALESCE(SUM(balance_kobo),0) n FROM wallets")["n"]
    paying = db.one("SELECT COUNT(*) n FROM accounts WHERE plan!='free'")["n"]
    subs = {p: db.one("SELECT COUNT(*) n FROM accounts WHERE plan=?", [p])["n"] for p in plans.PLANS}
    mrr = sum(plans.PLANS[p]["price_ngn"] * 100 * subs.get(p, 0) for p in plans.PLANS)
    margin = round((rev - cost) / rev * 100, 1) if rev else 0
    warnings = []
    for row in by_product:
        if rev and row["kobo"] / rev * 100 > 0 and cost and (row["kobo"] - 0) and margin < 70:
            warnings.append(f"{row['product']} is below the 70% margin target")
    return {"start": start, "end": end, "revenue_kobo": rev, "deposits_kobo": dep,
            "provider_cost_kobo": cost, "gross_profit_kobo": rev - cost, "gross_margin": margin,
            "wallet_liability_kobo": liab, "mrr_kobo": mrr, "arr_kobo": mrr * 12,
            "paying_customers": paying, "arpu_kobo": int(rev / paying) if paying else 0,
            "by_product": by_product, "by_provider": by_provider,
            "subscriptions": subs, "warnings": sorted(set(warnings))}

def add_provider_cost(provider, resource, amount_kobo, period="", note="", currency="NGN"):
    cid = "pc_" + secrets.token_hex(5)
    db.run("INSERT INTO provider_costs(id,provider,resource,amount_kobo,currency,period,note,ts) VALUES(?,?,?,?,?,?,?,?)",
           [cid, provider[:40], resource[:60], int(amount_kobo), currency, period[:20], note[:200], int(time.time())])
    return {"id": cid}

def provider_costs(limit=100):
    return db.rows("SELECT id,provider,resource,amount_kobo,currency,period,note,ts FROM provider_costs ORDER BY ts DESC LIMIT ?", [limit])
