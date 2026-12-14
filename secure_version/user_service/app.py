"""
SECURE User Management Service  ->  http://127.0.0.1:8080

Fixed version of vulnerable_version/user_service/app.py. Each fix is marked FIX-n
(same numbering as the VULN-n markers in the vulnerable file).
"""
import hmac
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "database", "secure_users.db"))

# FIX-2: secret comes from the environment; the default is a long dummy value for local labs only.
JWT_SECRET = os.environ.get("JWT_SECRET", "local-lab-only-secret-change-me-0123456789abcdef")
SERVICE_KEY = os.environ.get("SERVICE_KEY", "dummy-service-key")
TOKEN_LIFETIME = timedelta(minutes=15)  # FIX-2: tokens expire

MAX_ATTEMPTS, WINDOW_SECONDS = 5, 60  # FIX-8: 5 failed logins per minute per (IP, username)
FAILED_LOGINS = {}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # FIX-7: reject bodies over 16 KB (HTTP 413)

# FIX-7: strict, allow-list validation
EMAIL_RE = re.compile(r"[^@\s]{1,64}@[^@\s]+\.[^@\s]+")
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,30}")
PHONE_RE = re.compile(r"[0-9+\-\s]{0,20}")
CHECKS = {
    "username": lambda v: isinstance(v, str) and bool(USERNAME_RE.fullmatch(v)),
    "password": lambda v: isinstance(v, str) and 8 <= len(v) <= 64,
    "email": lambda v: isinstance(v, str) and len(v) <= 100 and bool(EMAIL_RE.fullmatch(v)),
    "full_name": lambda v: isinstance(v, str) and 1 <= len(v.strip()) <= 100,
    "phone": lambda v: isinstance(v, str) and bool(PHONE_RE.fullmatch(v)),
}


def validate(data, allowed, required=()):
    """Return an error message, or None when the body is valid."""
    if not isinstance(data, dict):
        return "Request body must be a JSON object"
    extra = sorted(set(data) - set(allowed))
    if extra:  # FIX-10: unknown / read-only fields (role, account_status, ...) are rejected
        return f"Unexpected or read-only fields: {extra}"
    missing = [f for f in required if f not in data]
    if missing:
        return f"Missing fields: {missing}"
    bad = sorted(k for k, v in data.items() if not CHECKS[k](v))
    if bad:
        return f"Invalid value for: {bad}"
    return None


def run(sql, params=(), commit=False):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(sql, params)  # FIX-1: always parameterised
        rows = cur.fetchall()
        if commit:
            conn.commit()
        return rows, cur.lastrowid, cur.rowcount
    finally:
        conn.close()


def profile_view(row):
    """FIX-6: explicit allow-list of fields. password, internal_notes, ... are never returned."""
    return {k: row[k] for k in ("id", "username", "email", "full_name", "phone", "role")}


def make_token(user):
    now = datetime.now(timezone.utc)
    return jwt.encode({"user_id": user["id"], "iat": now, "exp": now + TOKEN_LIFETIME},
                      JWT_SECRET, algorithm="HS256")


def token_required(f):
    """FIX-2 / FIX-5: every protected route verifies signature, expiry and that the user still exists."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify({"error": "Authentication required"}), 401
        try:
            claims = jwt.decode(header[7:], JWT_SECRET, algorithms=["HS256"],  # fixed algorithm list
                                options={"require": ["exp", "iat", "user_id"]})
        except jwt.PyJWTError:
            return jsonify({"error": "Invalid or expired token"}), 401
        rows, _, _ = run("SELECT * FROM users WHERE id = ?", (claims["user_id"],))
        if not rows or rows[0]["account_status"] != "active":
            return jsonify({"error": "Invalid or expired token"}), 401
        g.user = rows[0]  # the role always comes from the DB, never from the token
        return f(*args, **kwargs)
    return wrapper


def service_ok():
    return hmac.compare_digest(request.headers.get("X-Service-Key", ""), SERVICE_KEY)


def blocked(key):
    now = time.time()
    FAILED_LOGINS[key] = [t for t in FAILED_LOGINS.get(key, []) if now - t < WINDOW_SECONDS]
    return len(FAILED_LOGINS[key]) >= MAX_ATTEMPTS


@app.after_request
def security_headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


# FIX-9: generic errors only; details go to the server log, never to the client
@app.errorhandler(HTTPException)
def http_error(e):
    return jsonify({"error": e.name}), e.code


@app.errorhandler(Exception)
def unhandled_error(e):
    app.logger.exception("Unhandled error")
    return jsonify({"error": "Internal server error"}), 500


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "user-service (SECURE)"})


@app.post("/register")
def register():
    data = request.get_json(silent=True)
    err = validate(data, allowed=("username", "password", "email", "full_name", "phone"),
                   required=("username", "password", "email"))
    if err:
        return jsonify({"error": err}), 400
    try:
        _, new_id, _ = run(
            "INSERT INTO users (username, password, email, full_name, phone, role) "
            "VALUES (?, ?, ?, ?, ?, 'user')",  # FIX-10: role is always 'user'
            (data["username"], generate_password_hash(data["password"], method="pbkdf2:sha256"),
             data["email"], data.get("full_name"), data.get("phone")), commit=True)  # FIX-6: hashed password
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409
    return jsonify({"message": "User registered", "id": new_id, "username": data["username"]}), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True)
    if (not isinstance(data, dict) or not isinstance(data.get("username"), str)
            or not isinstance(data.get("password"), str)
            or len(data["username"]) > 50 or len(data["password"]) > 128):
        return jsonify({"error": "username and password (strings) are required"}), 400
    key = (request.remote_addr, data["username"].lower())
    if blocked(key):  # FIX-8
        return jsonify({"error": "Too many failed attempts. Try again later."}), 429, {"Retry-After": str(WINDOW_SECONDS)}
    rows, _, _ = run("SELECT * FROM users WHERE username = ?", (data["username"],))  # FIX-1
    user = rows[0] if rows else None
    if not user or user["account_status"] != "active" or not check_password_hash(user["password"], data["password"]):
        FAILED_LOGINS.setdefault(key, []).append(time.time())
        return jsonify({"error": "Invalid username or password"}), 401  # FIX-2/9: one generic message
    FAILED_LOGINS.pop(key, None)
    return jsonify({"message": "Login successful", "token": make_token(user),
                    "token_type": "Bearer", "expires_in": int(TOKEN_LIFETIME.total_seconds()),
                    "user": profile_view(user)})


@app.get("/me")
@token_required
def me():
    return jsonify(profile_view(g.user))


@app.get("/profile/<int:user_id>")
@token_required
def get_profile(user_id):
    if g.user["id"] != user_id and g.user["role"] != "admin":  # FIX-3: object-level authorisation
        return jsonify({"error": "Forbidden"}), 403
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(profile_view(rows[0]))


@app.put("/profile/<int:user_id>")
@token_required
def update_profile(user_id):
    if g.user["id"] != user_id:  # FIX-3: users may only edit themselves
        return jsonify({"error": "Forbidden"}), 403
    data = request.get_json(silent=True)
    err = validate(data, allowed=("email", "full_name", "phone"))  # FIX-10: role etc. not editable
    if err or not data:
        return jsonify({"error": err or "Nothing to update"}), 400
    sets = ", ".join(f"{k} = ?" for k in data)  # keys are already restricted to the allow-list
    run(f"UPDATE users SET {sets} WHERE id = ?", (*data.values(), user_id), commit=True)
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    return jsonify(profile_view(rows[0]))


@app.get("/search")
@token_required  # FIX-5
def search():
    q = request.args.get("q", "")
    if len(q) > 100:
        return jsonify({"error": "Query too long"}), 400
    rows, _, _ = run("SELECT id, username, full_name FROM users WHERE username LIKE ?", (f"%{q}%",))  # FIX-1
    return jsonify({"results": [dict(r) for r in rows]})


# ------------------- internal API used by the Admin Service ------------------- #
def internal_view(row):
    return {k: row[k] for k in ("id", "username", "email", "full_name", "phone", "role", "account_status")}


@app.get("/internal/users")
def internal_users():
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    rows, _, _ = run("SELECT * FROM users")
    return jsonify({"users": [internal_view(r) for r in rows]})


@app.get("/internal/users/<int:user_id>")
def internal_user(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(internal_view(rows[0]))


@app.put("/internal/users/<int:user_id>/role")
def internal_role(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("role") not in ("admin", "user"):  # FIX-7
        return jsonify({"error": "role must be 'admin' or 'user'"}), 400
    _, _, count = run("UPDATE users SET role = ? WHERE id = ?", (data["role"], user_id), commit=True)
    if count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"id": user_id, "role": data["role"]})


@app.delete("/internal/users/<int:user_id>")
def internal_delete(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    _, _, count = run("DELETE FROM users WHERE id = ?", (user_id,), commit=True)
    if count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"deleted": user_id})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=False)
