"""
Lumen Pay API - INTENTIONALLY VULNERABLE REST API (OWASP API Security Top 10 2023).

DO NOT deploy on a public network. Flaws are tagged [VULN-Axx] and catalogued in
docs/VULNERABILITIES.md. The documented surface is in openapi.yaml; /api/v0 is a
deliberately undocumented "shadow" API.
"""
import base64
import hashlib
import hmac
import json
import os
import time
import traceback

import requests
from flask import Flask, jsonify, request, send_file

app = Flask(__name__)

# [VULN-A02] Weak, hardcoded JWT secret (crackable with a wordlist)
JWT_SECRET = "secret123"

USERS = {
    1: {"id": 1, "email": "admin@lumen.test", "password": "Adm1n!2024", "role": "admin",
        "name": "Ada Admin", "ssn": "078-05-1120", "phone": "+1-555-0100"},
    2: {"id": 2, "email": "alice@lumen.test", "password": "alice123", "role": "customer",
        "name": "Alice Ng", "ssn": "219-09-9999", "phone": "+1-555-0101"},
    3: {"id": 3, "email": "bob@lumen.test", "password": "bob123", "role": "customer",
        "name": "Bob Ruiz", "ssn": "457-55-5462", "phone": "+1-555-0102"},
}
ACCOUNTS = {
    501: {"id": 501, "owner_id": 2, "iban": "GB33BUKB20201555555555", "balance": 2450.10},
    502: {"id": 502, "owner_id": 3, "iban": "GB94BARC10201530093459", "balance": 98100.00},
    503: {"id": 503, "owner_id": 1, "iban": "GB29NWBK60161331926819", "balance": 1500000.00},
}
TRANSACTIONS = [{"id": i, "account_id": 501 + (i % 3), "amount": round(i * 3.7, 2),
                 "memo": f"txn-{i}"} for i in range(1, 50001)]
OTP_CODES = {}


# ---------------------------------------------------------------- JWT helpers
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token(user):
    header = {"alg": "HS256", "typ": "JWT"}
    # [VULN-A02] No expiry claim; role trusted from token
    payload = {"sub": user["id"], "email": user["email"], "role": user["role"]}
    signing = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(payload).encode())
    sig = hmac.new(JWT_SECRET.encode(), signing.encode(), hashlib.sha256).digest()
    return signing + "." + b64url(sig)


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    try:
        h, p, s = auth[7:].split(".")
        header = json.loads(b64url_decode(h))
        payload = json.loads(b64url_decode(p))
    except Exception:  # noqa: BLE001
        return None
    # [VULN-A02] alg=none accepted: unsigned tokens are trusted
    if header.get("alg", "").lower() == "none":
        return payload
    expected = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    if hmac.compare_digest(b64url(expected), s):
        return payload
    return None


def require_auth():
    user = current_user()
    if not user:
        return None, (jsonify(error="unauthorized"), 401)
    return user, None


# ---------------------------------------------------------------- routes
@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "lumen-pay", "version": "1.4.2"}


@app.get("/openapi.yaml")
def spec():
    return send_file(os.path.join(os.path.dirname(__file__), "openapi.yaml"),
                     mimetype="application/yaml")


# [VULN-A04] No rate limiting / lockout on login (credential stuffing, brute force)
@app.post("/api/v1/auth/login")
def login():
    body = request.get_json(force=True, silent=True) or {}
    for u in USERS.values():
        if u["email"] == body.get("email") and u["password"] == body.get("password"):
            return {"token": make_token(u)}
    return jsonify(error="invalid credentials"), 401


# [VULN-A04] 4-digit OTP with unlimited attempts
@app.post("/api/v1/auth/otp/request")
def otp_request():
    body = request.get_json(force=True, silent=True) or {}
    OTP_CODES[body.get("email")] = f"{int(time.time()) % 10000:04d}"
    return {"sent": True}


@app.post("/api/v1/auth/otp/verify")
def otp_verify():
    body = request.get_json(force=True, silent=True) or {}
    email = body.get("email")
    if email in OTP_CODES and OTP_CODES[email] == str(body.get("code")):
        user = next(u for u in USERS.values() if u["email"] == email)
        return {"token": make_token(user)}
    return jsonify(error="invalid code"), 401


# [VULN-A03] Excessive data exposure: full user object incl. password, SSN
@app.get("/api/v1/users/me")
def me():
    user, err = require_auth()
    if err:
        return err
    return USERS.get(int(user["sub"]), {})


# [VULN-A03] Mass assignment: any field (incl. role) can be updated
@app.patch("/api/v1/users/me")
def update_me():
    user, err = require_auth()
    if err:
        return err
    record = USERS[int(user["sub"])]
    record.update(request.get_json(force=True, silent=True) or {})
    return record


# [VULN-A01] BOLA: account fetched by id with no ownership check
@app.get("/api/v1/accounts/<int:account_id>")
def get_account(account_id):
    user, err = require_auth()
    if err:
        return err
    acct = ACCOUNTS.get(account_id)
    return acct if acct else (jsonify(error="not found"), 404)


# [VULN-A04] Unrestricted resource consumption: unbounded page size
@app.get("/api/v1/accounts/<int:account_id>/transactions")
def transactions(account_id):
    user, err = require_auth()
    if err:
        return err
    limit = int(request.args.get("limit", 20))
    rows = [t for t in TRANSACTIONS if t["account_id"] == account_id][:limit]
    return {"count": len(rows), "items": rows}


# [VULN-A05] Broken function level authorization: any authenticated user can delete users
@app.delete("/api/v1/admin/users/<int:user_id>")
def admin_delete(user_id):
    user, err = require_auth()
    if err:
        return err
    removed = USERS.pop(user_id, None)
    return {"deleted": bool(removed), "id": user_id}


@app.get("/api/v1/admin/users")
def admin_list():
    user, err = require_auth()
    if err:
        return err
    return {"users": list(USERS.values())}


# [VULN-A07] SSRF via webhook "test" feature
@app.post("/api/v1/webhooks/test")
def webhook_test():
    user, err = require_auth()
    if err:
        return err
    url = (request.get_json(force=True, silent=True) or {}).get("url", "")
    try:
        r = requests.get(url, timeout=5)
        return {"status": r.status_code, "body": r.text[:4000]}
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}, 502


# [VULN-A09] Improper inventory: old v0 API, undocumented, no auth at all
@app.get("/api/v0/users")
def legacy_users():
    return {"users": list(USERS.values())}


@app.get("/api/v0/accounts")
def legacy_accounts():
    return {"accounts": list(ACCOUNTS.values())}


# [VULN-A10] Unsafe consumption of a third-party API: partner response trusted and eval'd
@app.post("/api/v1/fx/convert")
def fx_convert():
    body = request.get_json(force=True, silent=True) or {}
    partner = body.get("rate_source", os.environ.get("FX_PARTNER_URL", "http://partner:9000/rate"))
    try:
        rate_expr = requests.get(partner, timeout=3).text
        rate = eval(rate_expr)  # noqa: S307  partner returns e.g. "1.27"
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}, 502
    return {"amount": float(body.get("amount", 0)) * float(rate), "rate": rate}


# [VULN-A08] Security misconfiguration: stack traces returned; permissive CORS with creds
@app.errorhandler(Exception)
def on_error(exc):
    return jsonify(error=str(exc), trace=traceback.format_exc()), 500


@app.after_request
def cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin", "*")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PATCH,DELETE,OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization,Content-Type"
    return resp


if __name__ == "__main__":
    app.run(host=os.environ.get("BIND", "127.0.0.1"), port=int(os.environ.get("PORT", 8081)))
