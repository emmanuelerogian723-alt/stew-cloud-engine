"""Connect the owner's AWS account to Stew Cloud.

Credentials arrive from the console connect page, are checked against
sts:GetCallerIdentity before anything is stored, and are kept encrypted with a
key derived from STEW_ADMIN_SECRET. Nothing here is simulated: a wrong key fails
here, at connect time.
"""
import base64, hashlib, json, time
from . import config, db

def _fernet():
    from cryptography.fernet import Fernet
    key = hashlib.sha256((config.ADMIN_SECRET or "stew-dev").encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))

def _enc(s: str) -> str:
    return _fernet().encrypt(s.encode()).decode()

def _dec(s: str) -> str:
    return _fernet().decrypt(s.encode()).decode()

def ensure_table():
    db.run("""CREATE TABLE IF NOT EXISTS infra_creds(
        account_id TEXT PRIMARY KEY, provider TEXT, access_key_id TEXT,
        secret_enc TEXT, region TEXT, aws_account TEXT, arn TEXT, created_at INTEGER)""")

def save(aid, key_id, secret, region="eu-north-1"):
    import boto3
    ensure_table()
    s = boto3.session.Session(aws_access_key_id=key_id, aws_secret_access_key=secret, region_name=region)
    who = s.client("sts").get_caller_identity()
    db.run("INSERT OR REPLACE INTO infra_creds(account_id,provider,access_key_id,secret_enc,region,aws_account,arn,created_at) VALUES(?,?,?,?,?,?,?,?)",
           [aid, "aws", key_id, _enc(secret), region, who["Account"], who["Arn"], int(time.time())])
    return {"ok": True, "aws_account": who["Account"], "arn": who["Arn"], "region": region}

def status(aid):
    ensure_table()
    r = db.one("SELECT provider,access_key_id,region,aws_account,arn,created_at FROM infra_creds WHERE account_id=?", [aid])
    if not r:
        return {"connected": False}
    return {"connected": True, **r, "access_key_id": r["access_key_id"][:8] + "…"}

def session_for(aid, region=None):
    import boto3
    r = db.one("SELECT access_key_id,secret_enc,region FROM infra_creds WHERE account_id=?", [aid])
    if not r:
        raise ValueError("No AWS account connected")
    return boto3.session.Session(aws_access_key_id=r["access_key_id"],
                                 aws_secret_access_key=_dec(r["secret_enc"]),
                                 region_name=region or r["region"] or "eu-north-1")

def disconnect(aid):
    ensure_table()
    db.run("DELETE FROM infra_creds WHERE account_id=?", [aid])
    return {"connected": False}
