"""Profile: the account fields a customer owns (name, company, use case, phone)."""
from typing import Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from . import auth, db

router = APIRouter()
FIELDS = ("name", "company", "use_case", "phone")


def ensure_columns() -> None:
    for col in FIELDS:
        try:
            db.run(f"ALTER TABLE accounts ADD COLUMN {col} TEXT", [])
        except Exception:
            pass


class ProfileIn(BaseModel):
    name: Optional[str] = None
    company: Optional[str] = None
    use_case: Optional[str] = None
    phone: Optional[str] = None


def read_profile(aid: str) -> dict:
    try:
        row = db.one("SELECT id,email,name,company,use_case,phone,plan,created_at FROM accounts WHERE id=?", [aid])
    except Exception:
        ensure_columns()
        row = db.one("SELECT id,email,name,plan,created_at FROM accounts WHERE id=?", [aid])
    return row or {}


@router.patch("/v1/profile")
async def update_profile(b: ProfileIn, a=Depends(auth.console_account)):
    ensure_columns()
    sets, args = [], []
    for f in FIELDS:
        v = getattr(b, f)
        if v is not None:
            sets.append(f"{f}=?")
            args.append(v.strip()[:160])
    if sets:
        args.append(a["aid"])
        db.run(f"UPDATE accounts SET {', '.join(sets)} WHERE id=?", args)
    return {"ok": True, "profile": read_profile(a["aid"])}


@router.get("/v1/profile")
async def get_profile(a=Depends(auth.console_account)):
    return {"profile": read_profile(a["aid"])}
