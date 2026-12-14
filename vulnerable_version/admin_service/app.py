"""
VULNERABLE Admin Management Service  ->  http://127.0.0.2:8081

!!! FOR LOCAL TRAINING ONLY !!!  Talks to the User Service over REST.

  VULN-4 BFLA: admin endpoints only check "is the caller logged in?",
               never "is the caller an admin?".
  VULN-5 Missing Authentication: GET /admin/users needs no token at all.
  VULN-6 Excessive Data Exposure: user rows (with passwords) are relayed as-is.
  VULN-7 Improper Input Validation: any value is accepted as a role.
  VULN-9 Security Misconfiguration: stack traces are returned to the client.
"""
import os
import traceback

import requests
from flask import Flask, Response, jsonify, request
from werkzeug.exceptions import HTTPException

USER_SERVICE_URL = os.environ.get("USER_SERVICE_URL", "http://127.0.0.2:8080")
SERVICE_KEY = "dummy-service-key"

app = Flask(__name__)


def call_user_service(method, path, **kwargs):
    """Call the User Service and pass its answer straight back to our caller."""
    resp = requests.request(method, USER_SERVICE_URL + path,
                            headers={"X-Service-Key": SERVICE_KEY}, timeout=5, **kwargs)
    return Response(resp.text, status=resp.status_code, content_type="application/json")


def is_logged_in():
    """Asks the User Service who the token belongs to. Returns the user dict or None."""
    auth = request.headers.get("Authorization", "")
    if not auth:
        return None
    resp = requests.get(USER_SERVICE_URL + "/me", headers={"Authorization": auth}, timeout=5)
    return resp.json() if resp.status_code == 200 else None


@app.errorhandler(Exception)
def handle_error(e):  # VULN-9
    if isinstance(e, HTTPException):
        return e
    return jsonify({"error": str(e), "type": type(e).__name__, "trace": traceback.format_exc()}), 500


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "admin-service (VULNERABLE)"})


@app.get("/admin/users")
def list_users():
    # VULN-5: Missing Authentication - no token check whatsoever
    return call_user_service("GET", "/internal/users")


@app.get("/admin/users/<int:user_id>")
def get_user(user_id):
    if not is_logged_in():  # VULN-4: only checks login, NOT the "admin" role
        return jsonify({"error": "Authentication required"}), 401
    return call_user_service("GET", f"/internal/users/{user_id}")


@app.put("/admin/users/<int:user_id>/role")
def update_role(user_id):
    if not is_logged_in():  # VULN-4
        return jsonify({"error": "Authentication required"}), 401
    return call_user_service("PUT", f"/internal/users/{user_id}/role",
                             json=request.get_json(silent=True) or {})  # VULN-7: no role validation


@app.delete("/admin/users/<int:user_id>")
def delete_user(user_id):
    if not is_logged_in():  # VULN-4
        return jsonify({"error": "Authentication required"}), 401
    return call_user_service("DELETE", f"/internal/users/{user_id}")


if __name__ == "__main__":
    app.run(host="127.0.0.2", port=8081, debug=False)
