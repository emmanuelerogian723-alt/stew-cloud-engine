"""Stew Cloud pricing. Naira first, because that is how Nigerian developers actually pay.
Every plan is a hard monthly allowance; overage is pay-as-you-go via the wallet, never a surprise bill."""

PLANS = {
  "free": {
    "name": "Free", "price_ngn": 0, "price_usd": 0,
    "tagline": "Build and learn. No card, no timer.",
    "limits": {"calls_day": 10_000, "storage_mb": 100, "ai_tokens_month": 100_000,
               "db_rows": 10_000, "db_mb": 500, "memory_keys": 100000, "vectors": 10_000, "jobs_month": 500, "keys": 5,
               "compute_seconds_day": 1_800, "projects": 3, "vision_pages_month": 500, "provider_connections": 2, "egress_mb": 1024},
    "features": ["Every product on the platform", "100 MB storage", "100K AI tokens a month",
                 "5 API keys", "Community support"],
  },
  "builder": {
    "name": "Builder", "price_ngn": 4_900, "price_usd": 3.5,
    "tagline": "For solo developers shipping real apps.",
    "limits": {"calls_day": 100_000, "storage_mb": 1_000, "ai_tokens_month": 2_000_000,
               "db_rows": 500_000, "db_mb": 500, "memory_keys": 100000, "vectors": 200_000, "jobs_month": 20_000, "keys": 10,
               "compute_seconds_day": 7_200, "projects": 10, "vision_pages_month": 5_000, "provider_connections": 10, "egress_mb": 10240},
    "features": ["Everything in Free", "1 GB storage, zero egress", "2M AI tokens a month",
                 "Scoped keys per product", "Email support"],
    "popular": True,
  },
  "startup": {
    "name": "Startup", "price_ngn": 19_900, "price_usd": 14,
    "tagline": "For teams with customers and uptime to protect.",
    "limits": {"calls_day": 250_000, "storage_mb": 5_000, "ai_tokens_month": 20_000_000,
               "db_rows": 5_000_000, "db_mb": 500, "memory_keys": 100000, "vectors": 500_000, "jobs_month": 250_000, "keys": 50,
               "compute_seconds_day": 4_500, "projects": 25, "vision_pages_month": 50_000, "provider_connections": 50, "egress_mb": 51200},
    "features": ["Everything in Builder", "5 GB storage", "20M AI tokens a month",
                 "Usage webhooks", "WhatsApp support"],
  },
  "scale": {
    "name": "Scale", "price_ngn": 79_000, "price_usd": 55,
    "tagline": "High volume, dedicated attention.",
    "limits": {"calls_day": 2_500_000, "storage_mb": 25_000, "ai_tokens_month": 200_000_000,
               "db_rows": 50_000_000, "db_mb": 500, "memory_keys": 100000, "vectors": 5_000_000, "jobs_month": 2_500_000, "keys": 500,
               "compute_seconds_day": 30_000, "projects": 100, "vision_pages_month": 500_000, "provider_connections": 200, "egress_mb": 204800},
    "features": ["Everything in Startup", "25 GB storage", "200M AI tokens a month",
                 "Custom limits", "Dedicated support line and SLA"],
  },
}

# Pay-as-you-go prices, naira. Billed from the wallet only when a plan allowance is exhausted.
PAYG = {
  "ai_1k_tokens": 0.45, "storage_gb_month": 150, "db_100k_rows": 90,
  "vectors_10k": 60, "jobs_1k": 25, "calls_10k": 40, "compute_second": 0.35, "vision_page": 0.6,
}

ORDER = ["free", "builder", "startup", "scale"]

def public():
    return {"currency": "NGN", "plans": [{"id": k, **PLANS[k]} for k in ORDER], "payg": PAYG,
            "note": "Annual billing saves 2 months. Prices exclude VAT where applicable."}

def limits(plan: str) -> dict:
    return PLANS.get(plan, PLANS["free"])["limits"]


# ───────────────────────── product catalogue
# Every product is bought, enabled and metered on its own, but they all share one key.
PRODUCTS = [
  {"id": "storage", "name": "Stew Storage", "short": "Object storage",
   "tagline": "Files that never bill you for leaving.",
   "description": "S3-style object storage with signed download links, direct browser uploads and no egress fee. One bucket per account, namespaced by your key.",
   "features": ["Signed links, 60s to 24h", "Direct browser uploads", "Zero egress",
                "Per-file metadata", "Private by default"],
   "unit": "MB stored", "endpoint": "/v1/storage/files", "method": "POST", "colour": "blue",
   "docs": "POST /v1/storage/files with a multipart body. GET /v1/storage/files/{id}/url for a link."},
  {"id": "database", "name": "Stew Database", "short": "SQL database",
   "tagline": "A real SQL database per account, live in one call.",
   "description": "Every account gets its own isolated SQL space with automatic table namespacing, so a query can never touch another customer's rows.",
   "features": ["SQL over HTTPS", "Isolated per account", "No connection pool to manage",
                "Schema auto-namespacing", "Row-level limits per plan"],
   "unit": "rows", "endpoint": "/v1/database/query", "method": "POST", "colour": "violet",
   "docs": "POST /v1/database/query with {sql, args}. One statement per call."},
  {"id": "memory", "name": "Stew Memory", "short": "Key-value",
   "tagline": "Session state and agent memory with a TTL.",
   "description": "Fast key-value storage with optional expiry, built for chat sessions, feature flags, caches and agent scratchpads.",
   "features": ["TTL per key", "JSON values", "Prefix listing", "Atomic replace", "Namespaced per account"],
   "unit": "keys", "endpoint": "/v1/memory/{key}", "method": "PUT", "colour": "amber",
   "docs": "PUT /v1/memory/session/42 with {value, ttl}. GET the same path to read it."},
  {"id": "vector", "name": "Stew Vector", "short": "Vector search",
   "tagline": "Semantic recall without a vector database vendor.",
   "description": "Collections of text with embeddings and cosine search, for RAG, recommendations and long-term agent recall.",
   "features": ["Unlimited collections", "Metadata filters", "Top-k cosine search",
                "Batch upsert of 200", "Embeddings included"],
   "unit": "vectors", "endpoint": "/v1/vector/query", "method": "POST", "colour": "cyan",
   "docs": "POST /v1/vector/upsert then /v1/vector/query with {collection, query}."},
  {"id": "jobs", "name": "Stew Jobs", "short": "Background jobs",
   "tagline": "Queues, delays and retries that survive restarts.",
   "description": "A durable queue with a built-in worker. Send webhooks, email and scheduled work without running your own scheduler.",
   "features": ["Delayed jobs up to 7 days", "Automatic retries", "Webhook and email kinds",
                "Per-job status", "Crash-safe queue"],
   "unit": "jobs", "endpoint": "/v1/jobs", "method": "POST", "colour": "rose",
   "docs": "POST /v1/jobs with {kind, payload, delay}. Poll /v1/jobs/{id} for the result."},
  {"id": "ai", "name": "Stew AI", "short": "Models",
   "tagline": "One OpenAI-compatible endpoint, several minds behind it.",
   "description": "Chat, streaming, speech to text and embeddings behind one key. Requests are routed to whichever model answers best and falls back automatically.",
   "features": ["OpenAI-compatible", "Streaming responses", "Speech to text",
                "Embeddings", "Automatic model fallback"],
   "unit": "tokens", "endpoint": "/v1/chat/completions", "method": "POST", "colour": "emerald",
   "docs": "Point any OpenAI SDK at /v1 with your Stew key and model stew-auto."},
  {"id": "compute", "name": "Stew Compute", "short": "Sandboxes",
   "tagline": "Run code in a box with hard walls.",
   "description": "Short-lived sandboxes for Python, JavaScript and shell with CPU, memory, file-size and time limits enforced by the kernel.",
   "features": ["Python, JS and Bash", "Kernel-enforced limits", "No network by default",
                "15 second ceiling", "stdout and stderr back as JSON"],
   "unit": "seconds", "endpoint": "/v1/compute/run", "method": "POST", "colour": "orange",
   "docs": "POST /v1/compute/run with {language, code, stdin}."},
  {"id": "network", "name": "Stew Network", "short": "Egress and webhooks",
   "tagline": "Fetch safely, test webhooks instantly.",
   "description": "An SSRF-safe fetch proxy, DNS lookups and disposable inboxes that capture any webhook you point at them.",
   "features": ["SSRF-safe fetch", "DNS lookups", "Webhook test inboxes",
                "7-day capture retention", "Full request replay"],
   "unit": "requests", "endpoint": "/v1/network/fetch", "method": "POST", "colour": "slate",
   "docs": "POST /v1/network/fetch with {url}. POST /v1/network/inbox for a capture URL."},
]

PRODUCT_IDS = [p["id"] for p in PRODUCTS]

def product(pid: str) -> dict | None:
    return next((p for p in PRODUCTS if p["id"] == pid), None)

def catalogue():
    return {"products": PRODUCTS, "count": len(PRODUCTS)}
