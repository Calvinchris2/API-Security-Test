"""
VULNERABLE User Management Service  ->  http://127.0.0.2:8080

!!! FOR LOCAL TRAINING ONLY !!!
This application contains INTENTIONAL security flaws. Never deploy it,
never bind it to a public interface, never put real data in it.

Each flaw is marked with a comment:   # VULN-n: <name>
  VULN-1  SQL Injection                 VULN-6  Excessive Data Exposure
  VULN-2  Broken Authentication         VULN-7  Improper Input Validation
  VULN-3  BOLA / IDOR                   VULN-8  Missing Rate Limiting
  VULN-4  BFLA (see admin service)      VULN-9  Security Misconfiguration
  VULN-5  Missing Authentication        VULN-10 Mass Assignment
"""
import os
import sqlite3
import traceback

import jwt
from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.abspath(os.path.join(BASE_DIR, "..", "..", "database", "vulnerable_users.db"))

JWT_SECRET = "secret"  # VULN-2: weak, guessable signing key (and tokens are never verified, see below)
SERVICE_KEY = "dummy-service-key"  # shared secret the Admin Service uses for /internal/* calls
COLUMNS = ["username", "password", "email", "full_name", "phone", "role", "account_status", "internal_notes"]

app = Flask(__name__)


def run(sql, params=(), commit=False):
    """Run one SQL statement. Returns (rows, lastrowid, rowcount)."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        cur = conn.execute(sql, params)
        rows = cur.fetchall()
        if commit:
            conn.commit()
        return rows, cur.lastrowid, cur.rowcount
    finally:
        conn.close()


def make_token(user):
    # VULN-2: no "exp" claim -> the token never expires
    payload = {"user_id": user["id"], "username": user["username"], "role": user["role"]}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def current_claims():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        # VULN-2: signature is NOT verified, so anybody can forge a token
        return jwt.decode(header[7:], options={"verify_signature": False})
    except Exception:
        return None


def service_ok():
    return request.headers.get("X-Service-Key") == SERVICE_KEY


# --------------------------------------------------------------------------- #
# VULN-9: Security Misconfiguration - leaks stack trace, file paths, DB path
# --------------------------------------------------------------------------- #
@app.errorhandler(Exception)
def handle_error(e):
    if isinstance(e, HTTPException):
        return e
    return jsonify({"error": str(e), "type": type(e).__name__,
                    "database": DB_PATH, "trace": traceback.format_exc()}), 500


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "user-service (VULNERABLE)"})


@app.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    # VULN-7: no validation of type, length, format or emptiness
    username = data.get("username")
    password = data.get("password")
    email = data.get("email")
    full_name = data.get("full_name")
    phone = data.get("phone")
    # VULN-10: the client decides its own role and account status
    role = data.get("role", "user")
    status = data.get("account_status", "active")
    _, new_id, _ = run(
        "INSERT INTO users (username, password, email, full_name, phone, role, account_status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (username, password, email, full_name, phone, role, status), commit=True)  # VULN-6: plain-text password stored
    return jsonify({"message": "User registered", "id": new_id, "username": username,
                    "role": role, "account_status": status}), 201


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    # VULN-1: SQL built by string concatenation -> SQL injection
    # VULN-8: no rate limiting / lockout, unlimited password guessing
    sql = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    rows, _, _ = run(sql)
    if not rows:
        return jsonify({"error": "Invalid credentials", "query": sql}), 401  # VULN-9: leaks the SQL query
    user = rows[0]
    return jsonify({"message": "Login successful", "token": make_token(user),
                    "user": dict(user)})  # VULN-6: whole DB row incl. password returned


@app.get("/me")
def me():
    claims = current_claims()
    if not claims:
        return jsonify({"error": "Authentication required"}), 401
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (claims.get("user_id"),))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(dict(rows[0]))


@app.get("/profile/<int:user_id>")
def get_profile(user_id):
    if not current_claims():
        return jsonify({"error": "Authentication required"}), 401
    # VULN-3: BOLA - never checks that user_id belongs to the caller
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(dict(rows[0]))  # VULN-6: password, internal_notes, ... all returned


@app.put("/profile/<int:user_id>")
def update_profile(user_id):
    if not current_claims():
        return jsonify({"error": "Authentication required"}), 401
    data = request.get_json(silent=True) or {}
    # VULN-10: every column in the body is written, including role / account_status
    fields = {k: v for k, v in data.items() if k in COLUMNS}
    if not fields:
        return jsonify({"error": "Nothing to update"}), 400
    sets = ", ".join(f"{k} = ?" for k in fields)
    # VULN-3: BOLA - any logged-in user can update any other user
    # VULN-7: values are not validated
    run(f"UPDATE users SET {sets} WHERE id = ?", (*fields.values(), user_id), commit=True)
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(dict(rows[0]))


@app.get("/search")
def search():
    # VULN-5: no authentication required at all
    q = request.args.get("q", "")
    # VULN-1: SQL injection (UNION-based data extraction is possible)
    sql = f"SELECT id, username, email, full_name FROM users WHERE username LIKE '%{q}%'"
    rows, _, _ = run(sql)
    return jsonify({"results": [dict(r) for r in rows]})


# ------------------- internal API used by the Admin Service ------------------- #
@app.get("/internal/users")
def internal_users():
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    rows, _, _ = run("SELECT * FROM users")
    return jsonify({"users": [dict(r) for r in rows]})  # VULN-6: passwords included


@app.get("/internal/users/<int:user_id>")
def internal_user(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
    if not rows:
        return jsonify({"error": "User not found"}), 404
    return jsonify(dict(rows[0]))


@app.put("/internal/users/<int:user_id>/role")
def internal_role(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    role = (request.get_json(silent=True) or {}).get("role")
    _, _, count = run("UPDATE users SET role = ? WHERE id = ?", (role, user_id), commit=True)  # VULN-7: any value
    if count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"id": user_id, "role": role})


@app.delete("/internal/users/<int:user_id>")
def internal_delete(user_id):
    if not service_ok():
        return jsonify({"error": "Forbidden"}), 403
    _, _, count = run("DELETE FROM users WHERE id = ?", (user_id,), commit=True)
    if count == 0:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"deleted": user_id})


if __name__ == "__main__":
    # Bound to a separate loopback IP so it can run alongside the secure service.
    app.run(host="127.0.0.2", port=8080, debug=False)
