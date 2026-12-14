"""
SECURE Admin Management Service  ->  http://127.0.0.1:8081

Fixed version of vulnerable_version/admin_service/app.py.
  FIX-4/5  Every admin route is wrapped in @require_admin (authentication AND role check).
  FIX-6    The User Service now returns only safe fields, which we relay unchanged.
  FIX-7    Role values are validated against an allow-list.
  FIX-9    Generic error messages only.
"""
import os
from functools import wraps

import requests
from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

USER_SERVICE_URL = os.environ.get("USER_SERVICE_URL", "http://127.0.0.1:8080")
SERVICE_KEY = os.environ.get("SERVICE_KEY", "dummy-service-key")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


def call_user_service(method, path, **kwargs):
    try:
        resp = requests.request(method, USER_SERVICE_URL + path,
                                headers={"X-Service-Key": SERVICE_KEY}, timeout=5, **kwargs)
        return jsonify(resp.json()), resp.status_code
    except (requests.RequestException, ValueError):
        return jsonify({"error": "User service unavailable"}), 502


def require_admin(f):
    """FIX-4 / FIX-5: 401 when not authenticated, 403 when authenticated but not an admin."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Authentication required"}), 401
        try:
            resp = requests.get(USER_SERVICE_URL + "/me", headers={"Authorization": auth}, timeout=5)
        except requests.RequestException:
            return jsonify({"error": "User service unavailable"}), 502
        if resp.status_code != 200:
            return jsonify({"error": "Invalid or expired token"}), 401
        me = resp.json()
        if me.get("role") != "admin":
            return jsonify({"error": "Admin privileges required"}), 403
        g.admin = me
        return f(*args, **kwargs)
    return wrapper


@app.errorhandler(HTTPException)
def http_error(e):
    return jsonify({"error": e.name}), e.code


@app.errorhandler(Exception)
def unhandled_error(e):
    app.logger.exception("Unhandled error")
    return jsonify({"error": "Internal server error"}), 500


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "admin-service (SECURE)"})


@app.get("/admin/users")
@require_admin
def list_users():
    return call_user_service("GET", "/internal/users")


@app.get("/admin/users/<int:user_id>")
@require_admin
def get_user(user_id):
    return call_user_service("GET", f"/internal/users/{user_id}")


@app.put("/admin/users/<int:user_id>/role")
@require_admin
def update_role(user_id):
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or data.get("role") not in ("admin", "user"):  # FIX-7
        return jsonify({"error": "role must be 'admin' or 'user'"}), 400
    return call_user_service("PUT", f"/internal/users/{user_id}/role", json={"role": data["role"]})


@app.delete("/admin/users/<int:user_id>")
@require_admin
def delete_user(user_id):
    if user_id == g.admin["id"]:
        return jsonify({"error": "Admins cannot delete their own account"}), 400
    return call_user_service("DELETE", f"/internal/users/{user_id}")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8081, debug=False)
