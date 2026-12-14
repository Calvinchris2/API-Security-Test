# API Security Assessment Report

**Target:** User Management Service (`http://127.0.0.1:8080`) and Admin Management Service (`http://127.0.0.1:8081`)
**Scope:** 10 API vulnerabilities, local training environment, dummy data only
**Tools:** Postman (collection `API_Security_Lab.postman_collection.json`), Newman for automated verification
**Test accounts (dummy):** `admin / Admin@123` (id 1), `alice / Alice@123` (id 2), `bob / Bob@123` (id 3)

All "actual response" blocks below were captured from the running vulnerable application (long values shortened with `...`). Tokens and timestamps will differ on your machine.

> **Variables used in Postman requests:** `{{user_base_url}}` = `http://127.0.0.1:8080`, `{{admin_base_url}}` = `http://127.0.0.1:8081`, `{{user_token}}` = Alice's JWT, `{{admin_token}}` = admin's JWT, `{{user_id}}` = 2, `{{other_user_id}}` = 3 (Bob). They are filled automatically by the "1. Normal API Testing" folder.
> All requests with a body need the header `Content-Type: application/json`.

## Summary

| # | Vulnerability | OWASP API Security | Severity | Retest |
|---|---|---|---|---|
| 1 | SQL Injection | API8:2019 Injection / OWASP A03:2021 | **Critical** | Fixed |
| 2 | Broken Authentication | API2:2023 | **Critical** | Fixed |
| 3 | BOLA / IDOR | API1:2023 | **High** | Fixed |
| 4 | BFLA | API5:2023 | **High** | Fixed |
| 5 | Missing Authentication | API2:2023 (no authentication on a sensitive function) | **Critical** | Fixed |
| 6 | Excessive Data Exposure | API3:2023 Broken Object Property Level Authorization | **High** | Fixed |
| 7 | Improper Input Validation | API4:2023 (oversized input) / CWE-20 | **Medium** | Fixed |
| 8 | Missing Rate Limiting | API4:2023 Unrestricted Resource Consumption | **Medium** | Fixed |
| 9 | Security Misconfiguration | API8:2023 | **Medium** | Fixed |
| 10 | Mass Assignment | API3:2023 Broken Object Property Level Authorization | **High** | Fixed |

**Retesting result (Newman, 53 assertions):** Vulnerable environment: 53/53 pass (every vulnerability confirmed). Secure environment: 53/53 pass (every fix confirmed).

---

## 1. SQL Injection

- **OWASP:** API8:2019 Injection (OWASP Top 10 A03:2021). **Severity:** Critical (authentication bypass and full database disclosure).
- **Affected endpoints:** `POST /login`, `GET /search` (User Service).

**Vulnerable code** (`vulnerable_version/user_service/app.py`)
```python
sql = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
rows, _, _ = run(sql)
...
sql = f"SELECT id, username, email, full_name FROM users WHERE username LIKE '%{q}%'"
```
*Explanation:* user input is pasted directly into the SQL text. Characters such as `'` and `--` change the meaning of the query instead of being treated as data.

**Postman test A: login bypass**
- `POST {{user_base_url}}/login`, header `Content-Type: application/json`
- Body: `{"username": "admin'--", "password": "anything"}`
- The query becomes `... WHERE username = 'admin'--' AND password = 'anything'`. Everything after `--` is a comment, so the password check disappears.

**Actual vulnerable response**
```json
200 OK
{"message":"Login successful","token":"eyJhbGciOiJIUzI1NiIs...","user":{"id":1,"username":"admin","role":"admin","password":"Admin@123", ...}}
```

**Postman test B: UNION data extraction**
- `GET {{user_base_url}}/search?q=' UNION SELECT id,username,password,role FROM users--` (no authentication needed)
```json
200 OK
{"results":[{"email":"Admin@123","full_name":"admin","id":1,"username":"admin"},
            {"email":"Alice@123","full_name":"user","id":2,"username":"alice"},
            {"email":"Bob@123","full_name":"user","id":3,"username":"bob"}, ...]}
```
Passwords appear in the `email` column and roles in `full_name`, because the attacker chose which columns to UNION.

**Root cause:** SQL built by string concatenation (no parameterised queries).

**Secure code** (`secure_version/user_service/app.py`)
```python
rows, _, _ = run("SELECT * FROM users WHERE username = ?", (data["username"],))
...
rows, _, _ = run("SELECT id, username, full_name FROM users WHERE username LIKE ?", (f"%{q}%",))
```
Password is checked afterwards in Python with `check_password_hash`. `/search` also requires a token and limits the query length.

**Remediation:** always use parameterised queries, never concatenate input into SQL; return only needed columns; require authentication on search.

**Post-fix Postman test:** same two requests. **Expected secure responses:**
- Login: `401 {"error":"Invalid username or password"}`
- Search (with `Authorization: Bearer {{user_token}}`): `200 {"results":[]}`

*Why the fix works:* with `?` placeholders the database receives the SQL and the value separately, so `' UNION SELECT ...` is just an odd-looking username to search for.
**Retesting result:** Fixed (collection items "SQLi - Login bypass" and "SQLi - UNION dump" pass in Secure mode).

---

## 2. Broken Authentication

- **OWASP:** API2:2023 Broken Authentication. **Severity:** Critical.
- **Affected endpoints:** `POST /login`, and every endpoint that reads a token (`/me`, `/profile/{id}`, admin service calls).

**Vulnerable code**
```python
JWT_SECRET = "secret"                                     # weak key
payload = {"user_id": ..., "username": ..., "role": ...}  # no "exp": token lives forever
return jwt.decode(token, options={"verify_signature": False})   # signature never checked!
```
Passwords are also stored in plain text, and `/login` returns the SQL query in the error response.

**Postman tests**
1. *Invalid credentials:* `POST {{user_base_url}}/login` body `{"username":"alice","password":"wrong-password"}` → `401`. (Works in both versions; the vulnerable one also leaks the query.)
2. *Token never expires:* `GET {{user_base_url}}/me` with `Authorization: Bearer {{user_token}}`; decode the token at jwt.io. The payload has no `exp`.
3. *Forged token:* the collection builds an unsigned token (`alg: none`, payload `{"user_id":1,"role":"admin"}`) in a pre-request script and sends:
   `GET {{user_base_url}}/me` with `Authorization: Bearer {{forged_token}}`
   Manual token to paste: `eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyX2lkIjoxLCJ1c2VybmFtZSI6ImFkbWluIiwicm9sZSI6ImFkbWluIn0.`

**Actual vulnerable response**
```json
200 OK
{"id":1,"username":"admin","role":"admin","password":"Admin@123", ...}
```
An attacker became the administrator without knowing any password or secret.

**Root cause:** the server trusts whatever is inside the token. No signature verification, no expiry, weak secret, plain-text passwords.

**Secure code**
```python
claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"require": ["exp", "iat", "user_id"]})
...
jwt.encode({"user_id": user["id"], "iat": now, "exp": now + timedelta(minutes=15)}, JWT_SECRET, algorithm="HS256")
check_password_hash(user["password"], password)           # hashed passwords (PBKDF2)
return jsonify({"error": "Invalid username or password"}), 401   # one generic message
```
The role is always loaded from the database, never taken from the token. The secret comes from the `JWT_SECRET` environment variable.

**Remediation:** verify signatures with a fixed algorithm list, set short expiry, use a long random secret kept outside the code, hash passwords, return generic login errors.

**Post-fix Postman test:** repeat tests 2 and 3. **Expected:** token now contains `exp`; forged token → `401 {"error":"Invalid or expired token"}`.
*Why the fix works:* a token not signed with the server's secret fails verification, and `alg: none` is not in the allowed algorithm list.
**Retesting result:** Fixed.

---

## 3. Broken Object Level Authorization (BOLA / IDOR)

- **OWASP:** API1:2023. **Severity:** High.
- **Affected endpoints:** `GET /profile/{id}`, `PUT /profile/{id}`.

**Vulnerable code**
```python
@app.get("/profile/<int:user_id>")
def get_profile(user_id):
    if not current_claims():               # checks "logged in", never "is this MY profile?"
        return ..., 401
    rows, _, _ = run("SELECT * FROM users WHERE id = ?", (user_id,))
```

**Postman test** (logged in as Alice, id 2)
- `GET {{user_base_url}}/profile/{{other_user_id}}` with `Authorization: Bearer {{user_token}}`
- Write variant: `PUT {{user_base_url}}/profile/{{other_user_id}}`, body `{"email":"hacked@example.com"}`

**Actual vulnerable response**
```json
200 OK
{"id":3,"username":"bob","email":"bob@example.com","password":"Bob@123","internal_notes":"Dummy note: late payer", ...}
```

**Root cause:** the server authenticates the caller but never checks that the requested object belongs to them. Changing the ID in the URL is enough.

**Secure code**
```python
if g.user["id"] != user_id and g.user["role"] != "admin":   # GET: owner or admin
    return jsonify({"error": "Forbidden"}), 403
...
if g.user["id"] != user_id:                                  # PUT: owner only
    return jsonify({"error": "Forbidden"}), 403
```
**Remediation:** enforce ownership checks on every object access, using the identity from the verified token (never an ID sent by the client).
**Post-fix Postman test:** same requests. **Expected:** `403 {"error":"Forbidden"}`.
*Why the fix works:* the server compares the object's owner to the authenticated identity before returning data.
**Retesting result:** Fixed.

---

## 4. Broken Function Level Authorization (BFLA)

- **OWASP:** API5:2023. **Severity:** High.
- **Affected endpoints (Admin Service):** `GET /admin/users/{id}`, `PUT /admin/users/{id}/role`, `DELETE /admin/users/{id}`.

**Vulnerable code** (`vulnerable_version/admin_service/app.py`)
```python
@app.delete("/admin/users/<int:user_id>")
def delete_user(user_id):
    if not is_logged_in():                 # any valid user passes; role is never checked
        return jsonify({"error": "Authentication required"}), 401
    return call_user_service("DELETE", f"/internal/users/{user_id}")
```

**Postman tests** (using Alice's normal-user token)
- `GET {{admin_base_url}}/admin/users/{{other_user_id}}` with `Authorization: Bearer {{user_token}}`
- `PUT {{admin_base_url}}/admin/users/{{temp_user_id}}/role`, body `{"role":"admin"}`
- `DELETE {{admin_base_url}}/admin/users/{{temp_user_id}}`

**Actual vulnerable response**
```json
200 OK   {"id":4,"role":"admin"}        (role change by a normal user)
200 OK   {"deleted":4}                  (account deleted by a normal user)
```

**Root cause:** authentication was confused with authorisation. The service asks "who are you?" but not "are you allowed to do this?".

**Secure code**
```python
def require_admin(f):
    ...
    if me.get("role") != "admin":
        return jsonify({"error": "Admin privileges required"}), 403
```
Applied with `@require_admin` on every admin route.
**Remediation:** deny by default; apply a role check to every privileged function, ideally in one reusable decorator.
**Post-fix Postman test:** same three requests. **Expected:** `403 {"error":"Admin privileges required"}`. The legitimate admin request (`Control - Admin changes a role legitimately`) still returns `200`.
*Why the fix works:* the role is read from the database through the User Service, so a normal user cannot claim to be an admin.
**Retesting result:** Fixed.

---

## 5. Missing Authentication

- **OWASP:** API2:2023 Broken Authentication. **Severity:** Critical.
- **Affected endpoints:** `GET /admin/users` (Admin Service), `GET /search` (User Service).

**Vulnerable code**
```python
@app.get("/admin/users")
def list_users():
    # no authentication check at all
    return call_user_service("GET", "/internal/users")
```

**Postman test:** `GET {{admin_base_url}}/admin/users` with **no** `Authorization` header (and `GET {{user_base_url}}/search?q=al`).

**Actual vulnerable response**
```json
200 OK
{"users":[{"id":1,"username":"admin","password":"Admin@123","role":"admin", ...}, ...]}
```

**Root cause:** the developer forgot to protect the route.
**Secure code:** `@require_admin` on the admin route and `@token_required` on `/search`.
**Remediation:** protect every route by default (for example, one authentication decorator or `before_request` rule) and explicitly whitelist only public routes such as `/login`, `/register`, `/health`.
**Post-fix Postman test:** same requests without a token. **Expected:** `401 {"error":"Authentication required"}`.
*Why the fix works:* requests without a verified identity are stopped before any data is read.
**Retesting result:** Fixed.

---

## 6. Excessive Data Exposure

- **OWASP:** API3:2023 Broken Object Property Level Authorization. **Severity:** High.
- **Affected endpoints:** `GET /profile/{id}`, `POST /login`, `GET /admin/users`, `GET /me`.

**Vulnerable code**
```python
return jsonify(dict(rows[0]))      # the whole database row, including password and internal_notes
```

**Postman test:** `GET {{user_base_url}}/profile/{{user_id}}` with `Authorization: Bearer {{user_token}}`.

**Actual vulnerable response**
```json
200 OK
{"account_status":"active","created_at":"2026-12-11 06:21:13","email":"alice@example.com","full_name":"Alice Johnson",
 "id":2,"internal_notes":"Dummy note: VIP customer","password":"Alice@123","phone":"555-0101","role":"user","username":"alice"}
```

**Root cause:** the API returns internal objects directly instead of a purpose-built response.
**Secure code**
```python
def profile_view(row):
    return {k: row[k] for k in ("id", "username", "email", "full_name", "phone", "role")}
```
The User Service's internal API uses a similar allow-list, so the Admin Service never sees passwords.
**Remediation:** return explicit allow-lists of fields (response schemas); never serialise raw database rows; hash passwords.
**Post-fix Postman test:** same request. **Expected:** `200 {"id":2,"username":"alice","email":"alice@example.com","full_name":"Alice Johnson","phone":"555-0101","role":"user"}`
*Why the fix works:* sensitive columns are never copied into the response.
**Retesting result:** Fixed.

---

## 7. Improper Input Validation

- **OWASP:** API4:2023 Unrestricted Resource Consumption (oversized input), CWE-20 Improper Input Validation. **Severity:** Medium.
- **Affected endpoints:** `POST /register`, `PUT /profile/{id}`, `PUT /admin/users/{id}/role`.

**Vulnerable code**
```python
username = data.get("username")     # any type, any length, may be empty or None
password = data.get("password")
email = data.get("email")
```

**Postman tests** (`POST {{user_base_url}}/register`, `Content-Type: application/json`)

| Test | Body | Vulnerable result |
|---|---|---|
| Empty values | `{"username":"e1","password":"","email":""}` | `201 Created` |
| Null value | `{"username":"n1","password":null,"email":"n@example.com"}` | `500` + stack trace |
| Wrong types | `{"username":["a","b"],"password":12345,"email":{"x":1}}` | `500` + stack trace |
| Oversized | username = 100,000 × `A` | `201 Created` (100 KB stored) |
| Bad format | `{"username":"zz2","password":"x","email":"not-an-email"}` | `201 Created` |

**Actual vulnerable response (bad format)**
```json
201 Created
{"account_status":"active","id":4,"message":"User registered","role":"user","username":"zz2"}
```

**Root cause:** the server trusts the shape, type and size of client input.
**Secure code**
```python
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
CHECKS = {"username": lambda v: isinstance(v, str) and bool(USERNAME_RE.fullmatch(v)),
          "password": lambda v: isinstance(v, str) and 8 <= len(v) <= 64,
          "email":    lambda v: isinstance(v, str) and len(v) <= 100 and bool(EMAIL_RE.fullmatch(v)), ...}
```
**Remediation:** validate type, length, format and allowed values server-side with an allow-list; cap request body size.
**Post-fix Postman test:** same five requests. **Expected:** `400 {"error":"Invalid value for: ['email']"}` (or the matching field names); oversized body → `413 {"error":"Request Entity Too Large"}`.
*Why the fix works:* bad data is rejected before it reaches the database.
**Retesting result:** Fixed.

---

## 8. Missing Rate Limiting

- **OWASP:** API4:2023 Unrestricted Resource Consumption. **Severity:** Medium (enables password guessing and credential stuffing).
- **Affected endpoint:** `POST /login`.

**Vulnerable code:** `login()` has no counter, delay or lockout.

**Postman test:** `POST {{user_base_url}}/login`, body `{"username":"ratelimit_target","password":"wrong0"}`. In Postman, send it repeatedly (or use the Collection Runner with 10 iterations). The collection item "Rate Limiting - 9 rapid failed logins" sends 8 requests in a pre-request script and then a 9th.

**Actual vulnerable response**
```
Status codes for 8 rapid attempts: [401, 401, 401, 401, 401, 401, 401, 401]   (never 429)
```

**Root cause:** the server accepts unlimited attempts, so an attacker can try thousands of passwords.
**Secure code**
```python
MAX_ATTEMPTS, WINDOW_SECONDS = 5, 60
if blocked(key):    # key = (client IP, username)
    return jsonify({"error": "Too many failed attempts. Try again later."}), 429, {"Retry-After": "60"}
...
FAILED_LOGINS.setdefault(key, []).append(time.time())     # on every failed attempt
```
**Remediation:** limit attempts per account and per IP, return `429` with `Retry-After`; in production use a shared store such as Redis (this in-memory version is for learning and resets when the app restarts).
**Post-fix Postman test:** same requests. **Expected:** attempts 1-5 return `401`, then `429 {"error":"Too many failed attempts. Try again later."}`. Wait 60 seconds to try again.
*Why the fix works:* the attacker's guesses per minute are capped.
**Retesting result:** Fixed.

---

## 9. Security Misconfiguration

- **OWASP:** API8:2023. **Severity:** Medium (information disclosure that helps further attacks).
- **Affected endpoints:** any endpoint that fails, e.g. `POST /login`, `POST /register`.

**Vulnerable code**
```python
@app.errorhandler(Exception)
def handle_error(e):
    return jsonify({"error": str(e), "type": type(e).__name__,
                    "database": DB_PATH, "trace": traceback.format_exc()}), 500
```
`/login` also returns the SQL query on a failed login.

**Postman tests**
- `POST {{user_base_url}}/login`, body `{"username":"'","password":"x"}`
- `POST {{user_base_url}}/register`, body `{"username":"alice","password":"Alice@123","email":"d@example.com"}` (duplicate)

**Actual vulnerable response**
```json
500 Internal Server Error
{"database":"/home/claude/api_security_lab/database/vulnerable_users.db",
 "error":"unrecognized token: \"x'\"","trace":"Traceback (most recent call last):\n File \".../flask/app.py\", line 917 ...
  File \".../vulnerable_version/user_service/app.py\", line 112, in login\n rows, _, _ = run(sq...","type":"OperationalError"}
```
The response reveals the database type, file paths, source file names and code structure.

**Root cause:** debugging information is returned to clients.
**Secure code**
```python
@app.errorhandler(Exception)
def unhandled_error(e):
    app.logger.exception("Unhandled error")      # details stay in the server log
    return jsonify({"error": "Internal server error"}), 500
```
Plus `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` headers.
**Remediation:** generic client errors, detailed server-side logging, debug features off, validated input so errors are rare.
**Post-fix Postman test:** same requests. **Expected:** `401 {"error":"Invalid username or password"}` and `409 {"error":"Username already exists"}`; no trace, path or SQL.
*Why the fix works:* clients only see what they need; developers still see full details in the log.
**Retesting result:** Fixed.

---

## 10. Mass Assignment

- **OWASP:** API3:2023 Broken Object Property Level Authorization. **Severity:** High (privilege escalation).
- **Affected endpoints:** `POST /register`, `PUT /profile/{id}`.

**Vulnerable code**
```python
role = data.get("role", "user")                                # register: client chooses its role
fields = {k: v for k, v in data.items() if k in COLUMNS}       # update: any column, including role
run(f"UPDATE users SET {sets} WHERE id = ?", (*fields.values(), user_id), commit=True)
```

**Postman tests**
- `POST {{user_base_url}}/register`, body `{"username":"mass1","password":"Pass@1234","email":"m@x.io","role":"admin"}`
- `PUT {{user_base_url}}/profile/{{user_id}}` with a normal user's token, body `{"role":"admin","account_status":"active"}`

**Actual vulnerable response**
```json
201 Created
{"account_status":"active","id":5,"message":"User registered","role":"admin","username":"mass1"}
```
The attacker created an administrator account with a single request.

**Root cause:** request fields are bound directly to database columns without separating user-editable fields from privileged ones.
**Secure code**
```python
err = validate(data, allowed=("email", "full_name", "phone"))   # anything else is rejected
...
"VALUES (?, ?, ?, ?, ?, 'user')"                                  # register: role fixed on the server
```
**Remediation:** explicit allow-lists of writable fields per endpoint; set privileged fields only on the server; changing roles is only possible through the admin endpoint (which is role-checked).
**Post-fix Postman test:** same requests. **Expected:** `400 {"error":"Unexpected or read-only fields: ['account_status', 'role']"}`
*Why the fix works:* the server never accepts a field the user is not supposed to control.
**Retesting result:** Fixed.

---

## Retesting Summary

| Vulnerability | Collection item(s) | Vulnerable mode | Secure mode |
|---|---|---|---|
| SQL Injection | SQLi login bypass, UNION dump | Exploited | Blocked (401 / empty) |
| Broken Authentication | Forged JWT, token expiry | Exploited | Blocked (401, `exp` present) |
| BOLA | Alice reads/edits Bob | 200 | 403 |
| BFLA | Normal user calls admin endpoints | 200 | 403 |
| Missing Authentication | `/admin/users`, `/search` without token | 200 | 401 |
| Excessive Data Exposure | profile, admin list, login | passwords visible | fields removed |
| Improper Input Validation | empty / null / types / oversized / format | 201 or 500 | 400 / 413 |
| Missing Rate Limiting | 9 rapid logins | never 429 | 429 |
| Security Misconfiguration | DB error, duplicate user, bad JSON | trace and SQL leaked | generic errors |
| Mass Assignment | register and update with `role` | role changed | 400 |

## Known limits of the secure version (honest notes)

This is a teaching project, not a production template. Before real use you would also want: HTTPS, a production WSGI server, a shared rate-limit store (Redis), token revocation/refresh tokens, audit logging, account lockout notifications, and protection of the service-to-service key (for example mutual TLS). The registration endpoint reveals whether a username exists (409); many production systems accept this trade-off, others send an email instead.
