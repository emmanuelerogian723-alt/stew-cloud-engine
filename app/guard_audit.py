"""Stew Guard audit: the checks that actually find problems in an account.

Every check reads real platform state: keys, stored files, VPN peers, Guard settings,
abuse events and database usage. Nothing here is invented, and a check that cannot
read its source reports nothing rather than a guess.
"""
import hashlib, json, re, secrets, time
from . import db

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SENSITIVE_NAME = re.compile(
    r"(?i)(\.env|\.pem|\.key$|\.p12$|id_rsa|id_ed25519|credentials|secret|password"
    r"|\.sql$|\.dump$|\.bak$|backup|wallet|keystore|\.pfx$)")


def init():
    for sql in (
        "CREATE TABLE IF NOT EXISTS guard_findings("
        "id TEXT PRIMARY KEY, account_id TEXT, check_name TEXT, fingerprint TEXT,"
        "severity TEXT, title TEXT, detail TEXT, remediation TEXT,"
        "created_at INTEGER, last_seen INTEGER, resolved_at INTEGER)",
        "CREATE INDEX IF NOT EXISTS guard_find ON guard_findings(account_id, resolved_at)",
        "CREATE INDEX IF NOT EXISTS guard_find_fp ON guard_findings(account_id, fingerprint)",
    ):
        try:
            db.run(sql)
        except Exception:
            pass


def _fp(check: str, detail: str) -> str:
    return hashlib.sha256((check + "|" + detail).encode()).hexdigest()[:24]


def _add(out, check, severity, title, detail, remediation):
    out.append({"check": check, "severity": severity, "title": title,
                "detail": detail, "remediation": remediation})


# ─────────────────────────────── individual checks
def _check_keys(aid, out):
    try:
        keys = db.rows("SELECT id,label,scopes,created_at,last_used,revoked,expires_at "
                       "FROM api_keys WHERE account_id=?", [aid])
    except Exception:
        return
    now = int(time.time())
    live = [k for k in keys if not k["revoked"]]
    for k in live:
        exp = k.get("expires_at")
        if exp and int(exp) < now:
            _add(out, "key_expired", "medium", f"Key '{k['label']}' has expired",
                 f"Key {k['id']} expired on {time.strftime('%d %b %Y', time.gmtime(int(exp)))} but is still listed.",
                 "Revoke it and create a scoped replacement.")
        if not k.get("last_used") and k["created_at"] and now - int(k["created_at"]) > 90 * 86400:
            _add(out, "key_unused", "low", f"Key '{k['label']}' has never been used",
                 "An unused key older than 90 days is standing exposure with no benefit.",
                 "Revoke it. Create a new one when you actually need it.")
        if (k.get("scopes") or "") == "*" and now - int(k["created_at"] or now) > 180 * 86400:
            _add(out, "key_broad_scope", "low", f"Key '{k['label']}' is old and full-scope",
                 "This key can reach every product and is over 180 days old.",
                 "Replace it with a key scoped to the products you use.")
    if len(live) > 8:
        _add(out, "key_count", "low", f"{len(live)} active keys",
             "Many active keys widen the blast radius if any one leaks.",
             "Revoke keys you no longer use.")


def _check_files(aid, out):
    try:
        files = db.rows("SELECT id,name,size,created_at FROM files WHERE account_id=? "
                        "ORDER BY created_at DESC LIMIT 400", [aid])
    except Exception:
        return
    for f in files:
        if SENSITIVE_NAME.search(f["name"] or ""):
            _add(out, "file_sensitive_name", "high",
                 f"Sensitive-looking file stored: {f['name']}",
                 f"File {f['id']} is named like a credential or database dump.",
                 "Delete it, or keep secrets in Vault instead of object storage.")


def _check_vpn(aid, out):
    try:
        peers = db.rows("SELECT id,device,country,expires_at,revoked,created_at "
                        "FROM vpn_peers WHERE account_id=? AND revoked=0", [aid])
    except Exception:
        return
    now = int(time.time())
    for p in peers:
        if p.get("expires_at") and int(p["expires_at"]) < now:
            _add(out, "vpn_peer_expired", "low", f"VPN peer '{p['device']}' expired",
                 f"Peer {p['id']} ({p['country']}) passed its expiry but was never revoked.",
                 "Revoke it so the key cannot be reused.")


def _check_guard_settings(aid, out):
    try:
        row = db.one("SELECT site_key,mode,origins FROM guard_settings WHERE account_id=?", [aid])
    except Exception:
        return
    if not row:
        return
    try:
        origins = json.loads(row.get("origins") or "[]")
    except Exception:
        origins = []
    if not origins:
        _add(out, "guard_no_origins", "medium", "Guard accepts challenges from any origin",
             f"Site key {row['site_key']} has no origin allowlist, so a stolen key can be used anywhere.",
             "Add your real domains to the Guard origin allowlist.")
    if (row.get("mode") or "") == "off":
        _add(out, "guard_off", "medium", "Guard protection is switched off",
             "The site key exists but challenges are disabled.",
             "Set Guard mode to monitor or enforce.")


def _check_events(aid, out):
    try:
        rows = db.rows("SELECT severity, COUNT(*) n FROM guard_events "
                       "WHERE account_id=? AND ts > ? GROUP BY severity",
                       [aid, int(time.time()) - 7 * 86400])
    except Exception:
        return
    for r in rows:
        if r["severity"] in ("critical", "high") and r["n"]:
            _add(out, "guard_events", "high",
                 f"{r['n']} {r['severity']} abuse events in the last 7 days",
                 "Guard recorded serious traffic against this account's endpoints.",
                 "Review the events and tighten rate limits or block the sources.")


def _check_database(aid, out):
    try:
        from . import tenant, plans, auth
        acct = db.one("SELECT plan FROM accounts WHERE id=?", [aid])
        limit = plans.limits((acct or {}).get("plan") or "free").get("db_mb") or 500
        u = tenant.usage(aid)
    except Exception:
        return
    pct = (u["mb"] / limit * 100) if limit else 0
    if pct >= 100:
        _add(out, "db_full", "high", "Database is full",
             f"{u['mb']:.1f} MB used of {limit} MB. Writes are now refused.",
             "Delete or export rows to get back under the limit.")
    elif pct >= 80:
        _add(out, "db_near_full", "medium", "Database is over 80% full",
             f"{u['mb']:.1f} MB used of {limit} MB.",
             "Prune old rows or archive them before writes start failing.")


CHECKS = (_check_keys, _check_files, _check_vpn, _check_guard_settings, _check_events, _check_database)


def audit(account_id) -> dict:
    """Run every check, then persist what it found. Safe to call as often as you like."""
    out = []
    for check in CHECKS:
        try:
            check(account_id, out)
        except Exception:
            continue  # one broken source never hides the others

    now = int(time.time())
    seen = set()
    for f in out:
        fp = _fp(f["check"], f["detail"])
        seen.add(fp)
        try:
            row = db.one("SELECT id FROM guard_findings WHERE account_id=? AND fingerprint=? AND resolved_at IS NULL",
                         [account_id, fp])
        except Exception:
            continue
        if row:
            try:
                db.run("UPDATE guard_findings SET last_seen=?, severity=? WHERE id=?",
                       [now, f["severity"], row["id"]])
            except Exception:
                pass
        else:
            try:
                db.run("INSERT INTO guard_findings(id,account_id,check_name,fingerprint,severity,"
                       "title,detail,remediation,created_at,last_seen,resolved_at) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,NULL)",
                       ["gf_" + secrets.token_hex(6), account_id, f["check"], fp, f["severity"],
                        f["title"], f["detail"], f["remediation"], now, now])
            except Exception:
                pass

    # anything previously open that this audit no longer finds is now fixed
    try:
        open_rows = db.rows("SELECT id,fingerprint FROM guard_findings "
                            "WHERE account_id=? AND resolved_at IS NULL", [account_id])
        for r in open_rows:
            if r["fingerprint"] not in seen:
                db.run("UPDATE guard_findings SET resolved_at=? WHERE id=?", [now, r["id"]])
    except Exception:
        pass

    return summary(account_id, fresh=out)


def findings(account_id, include_resolved=False) -> list:
    try:
        q = ("SELECT * FROM guard_findings WHERE account_id=?"
             + ("" if include_resolved else " AND resolved_at IS NULL")
             + " ORDER BY created_at DESC LIMIT 200")
        rows = db.rows(q, [account_id])
    except Exception:
        return []
    rows.sort(key=lambda r: SEV_ORDER.get(r.get("severity"), 9))
    return rows


def resolve(account_id, finding_id) -> dict:
    now = int(time.time())
    db.run("UPDATE guard_findings SET resolved_at=? WHERE id=? AND account_id=?",
           [now, finding_id, account_id])
    return summary(account_id)


def summary(account_id, fresh=None) -> dict:
    rows = findings(account_id)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for r in rows:
        counts[r.get("severity", "info")] = counts.get(r.get("severity", "info"), 0) + 1
    total = sum(counts.values())
    # score out of 100: critical costs the most
    score = max(0, 100 - counts["critical"] * 30 - counts["high"] * 12
                - counts["medium"] * 5 - counts["low"] * 2)
    return {"score": score, "total": total, "counts": counts,
            "grade": "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D",
            "findings": rows[:50], "checked_at": int(time.time()),
            "fresh": fresh if fresh is not None else None}


init()
