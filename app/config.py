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
