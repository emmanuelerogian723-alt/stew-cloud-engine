"""Stew Cloud pricing. Naira first, because that is how Nigerian developers actually pay.
Every plan is a hard monthly allowance; overage is pay-as-you-go via the wallet, never a surprise bill."""

PLANS = {
  "free": {
    "name": "Free", "price_ngn": 0, "price_usd": 0,
    "tagline": "Build and learn. No card, no timer.",
    "limits": {"calls_day": 1_000, "storage_mb": 500, "ai_tokens_month": 100_000,
               "db_rows": 10_000, "vectors": 2_000, "jobs_month": 500, "keys": 2},
    "features": ["All 8 services", "Community support", "Shared rate limits"],
  },
  "builder": {
    "name": "Builder", "price_ngn": 4_900, "price_usd": 3.5,
    "tagline": "For solo developers shipping real apps.",
    "limits": {"calls_day": 25_000, "storage_mb": 10_000, "ai_tokens_month": 2_000_000,
               "db_rows": 500_000, "vectors": 50_000, "jobs_month": 20_000, "keys": 10},
    "features": ["Everything in Free", "10GB storage, zero egress", "Priority routing", "Email support"],
    "popular": True,
  },
  "startup": {
    "name": "Startup", "price_ngn": 19_900, "price_usd": 14,
    "tagline": "For teams with customers and uptime to protect.",
    "limits": {"calls_day": 250_000, "storage_mb": 100_000, "ai_tokens_month": 20_000_000,
               "db_rows": 5_000_000, "vectors": 500_000, "jobs_month": 250_000, "keys": 50},
    "features": ["Everything in Builder", "100GB storage", "Scoped keys per service", "Usage webhooks", "WhatsApp support"],
  },
  "scale": {
    "name": "Scale", "price_ngn": 79_000, "price_usd": 55,
    "tagline": "High volume, dedicated attention.",
    "limits": {"calls_day": 2_500_000, "storage_mb": 1_000_000, "ai_tokens_month": 200_000_000,
               "db_rows": 50_000_000, "vectors": 5_000_000, "jobs_month": 2_500_000, "keys": 500},
    "features": ["Everything in Startup", "1TB storage", "Custom limits", "Dedicated support line", "SLA"],
  },
}

# Pay-as-you-go prices, naira. Billed from the wallet only when a plan allowance is exhausted.
PAYG = {
  "ai_1k_tokens": 0.45, "storage_gb_month": 150, "db_100k_rows": 90,
  "vectors_10k": 60, "jobs_1k": 25, "calls_10k": 40,
}

ORDER = ["free", "builder", "startup", "scale"]

def public():
    return {"currency": "NGN", "plans": [{"id": k, **PLANS[k]} for k in ORDER], "payg": PAYG,
            "note": "Annual billing saves 2 months. Prices exclude VAT where applicable."}

def limits(plan: str) -> dict:
    return PLANS.get(plan, PLANS["free"])["limits"]
