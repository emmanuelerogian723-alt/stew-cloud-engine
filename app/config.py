"""All provider credentials come from environment variables. Nothing is hardcoded."""
import os

def env(name: str, default: str = "") -> str:
    return (os.environ.get(name) or default).strip()

R2_ENDPOINT   = env("R2_ENDPOINT")
R2_ACCESS_KEY = env("R2_ACCESS_KEY_ID")
R2_SECRET     = env("R2_SECRET_ACCESS_KEY")
R2_BUCKET     = env("R2_BUCKET", "stew-cloud-files")

TURSO_URL     = env("TURSO_DATABASE_URL")      # libsql://name-org.turso.io
TURSO_TOKEN   = env("TURSO_AUTH_TOKEN")

GROQ_KEY      = env("GROQ_API_KEY")
RESEND_KEY    = env("RESEND_API_KEY")
PAYSTACK_KEY  = env("PAYSTACK_SECRET_KEY")
SITE_URL      = env("SITE_URL", "https://stewcloud.vercel.app")

ADMIN_SECRET  = env("STEW_ADMIN_SECRET")
PUBLIC_URL    = env("PUBLIC_URL", "https://stew-cloud-engine.onrender.com")
PORT          = int(env("PORT", "10000"))

# provider control plane
RENDER_KEY        = env("RENDER_API_KEY")
RENDER_SERVICE_ID = env("RENDER_SERVICE_ID", "srv-dc6l6bijnfac73al20qg")
VERCEL_KEY        = env("VERCEL_TOKEN")
GITHUB_TOKEN      = env("GITHUB_TOKEN")
GITHUB_VAULT_REPO = env("GITHUB_VAULT_REPO")

# provider platform APIs (control plane, not data plane)
NEON_TOKEN      = env("NEON_API_TOKEN")
TURSO_PLATFORM  = env("TURSO_API_TOKEN")
PRISMA_TOKEN    = env("PRISMA_SERVICE_TOKEN")

# accounts allowed to see provider-level detail
OWNER_EMAILS = [e.strip().lower() for e in env("OWNER_EMAILS", "emmanuelerogian723@gmail.com").split(",") if e.strip()]

# model gateway upstreams
OPENROUTER_KEY  = env("OPENROUTER_API_KEY_2") or env("OPENROUTER_API_KEY")
HF_TOKEN        = env("HF_TOKEN")
GUARD_SECRET    = env("GUARD_SECRET")

# shared secret the VPN nodes use to authenticate peer calls from the control plane
VISION_URL    = env("STEW_VISION_URL")
VISION_TOKEN  = env("STEW_VISION_TOKEN")

NODE_TOKEN      = env("STEW_NODE_TOKEN")
