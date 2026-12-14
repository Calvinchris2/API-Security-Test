# API Security Testing Lab (Flask + Postman)

Two small Flask services that talk to each other over REST. Each one exists in a **vulnerable** and a **secure** version, so you can attack the vulnerable code with Postman, read the flaw, then verify the fix.

> **Safety:** the vulnerable apps contain deliberate flaws. They bind to loopback (`127.0.0.2`) only and use dummy data. Do not change the host to `0.0.0.0`, do not deploy them, do not reuse these passwords anywhere.

## Project structure

```
api_security_lab/
├── README.md
├── requirements.txt
├── database/
│   └── init_db.py                      creates vulnerable_users.db and secure_users.db (SQLite)
├── vulnerable_version/
│   ├── user_service/app.py             User Service, port 8080 (flawed)
│   └── admin_service/app.py            Admin Service, port 8081 (flawed)
├── secure_version/
│   ├── user_service/app.py             fixed User Service, port 8080
│   └── admin_service/app.py            fixed Admin Service, port 8081
├── postman_collection/
│   ├── API_Security_Lab.postman_collection.json
│   ├── API_Security_Lab_Vulnerable.postman_environment.json
│   └── API_Security_Lab_Secure.postman_environment.json
└── security_reports/
    └── security_assessment_report.md   all 10 vulnerabilities: code, requests, responses, fixes
```

Both versions use the same ports on separate loopback IPs, so all four services can run at once:

| Version | User Service | Admin Service |
|---|---|---|
| Secure | `http://127.0.0.1:8080` | `http://127.0.0.1:8081` |
| Vulnerable | `http://127.0.0.2:8080` | `http://127.0.0.2:8081` |

## How the two services work together

```
Postman ──► User Service (8080)  ◄── REST ──  Admin Service (8081) ◄── Postman
            register / login / profile          /admin/users ...
            JWT + SQLite database               validates tokens via GET /me,
            /internal/* (needs X-Service-Key)   then calls /internal/* for data
```

- Users log in on the **User Service** and receive a JWT.
- To use the **Admin Service**, send that JWT to it. The Admin Service asks the User Service `GET /me` ("who is this token?"), then reads or changes users through the User Service's `/internal/*` endpoints using a shared service key (`dummy-service-key`).
- Only the User Service touches the database.

## Dummy data

| id | username | password | role |
|---|---|---|---|
| 1 | admin | Admin@123 | admin |
| 2 | alice | Alice@123 | user |
| 3 | bob | Bob@123 | user |

## Step 1: Install Python

Install Python 3.10 or newer from https://www.python.org/downloads/ (on Windows, tick **"Add python.exe to PATH"**). Check it:

```
python --version        (on macOS/Linux you may need: python3 --version)
```

## Step 2: Create a virtual environment and install dependencies

Open a terminal in the `api_security_lab` folder.

```
python -m venv venv

# activate it:
venv\Scripts\activate           # Windows (PowerShell: venv\Scripts\Activate.ps1)
source venv/bin/activate        # macOS / Linux

pip install -r requirements.txt
```

You must activate the virtual environment in every new terminal window.

## Step 3: Initialise the database

```
python database/init_db.py
```

This creates `database/vulnerable_users.db` (plain-text passwords) and `database/secure_users.db` (hashed passwords). **Run it again any time you want a clean reset**; it deletes and recreates both.

## Step 4: Run all four applications

Open **four terminals** (activate the venv in each), then start one service in each terminal:

```
python secure_version/user_service/app.py          # http://127.0.0.1:8080
python secure_version/admin_service/app.py         # http://127.0.0.1:8081
python vulnerable_version/user_service/app.py      # http://127.0.0.2:8080
python vulnerable_version/admin_service/app.py     # http://127.0.0.2:8081
```

Quick check in a browser: visit `/health` on each of the four URLs above. The vulnerable Admin Service is configured to call the vulnerable User Service, and the secure Admin Service calls the secure User Service.

## Step 5: Import the Postman collection

1. Open Postman → **Import** → select all three files in `postman_collection/`.
2. In the top-right environment dropdown choose **API Security Lab - Vulnerable** or **API Security Lab - Secure**. Each environment targets its matching IP.
3. The collection already defines these variables: `user_base_url`, `admin_base_url`, `user_token`, `admin_token`, `user_id`, `other_user_id`, `admin_id` (tokens and IDs are filled in automatically by the login requests). The environment sets `mode`.

## Step 6: Execute the security tests

**Whole collection:** right-click the collection → **Run collection** → keep the order → **Run**. In *Vulnerable* mode a green test means *"the vulnerability exists"* (test names start with `VULNERABLE:`).

**One request at a time (recommended for learning):** run folder **1. Normal API Testing** first (it logs in and saves tokens), then open any request in folders 2-8, read its description, click **Send**, and look at the response and the *Test Results* tab.

| Folder | Vulnerabilities it demonstrates |
|---|---|
| 1. Normal API Testing | working baseline (login, profile, search, admin list) |
| 2. Authentication Testing | Broken Authentication (forged token, no expiry), Missing Authentication |
| 3. Authorization Testing | BOLA, BFLA, Mass Assignment |
| 4. SQL Injection Testing | login bypass, UNION password dump |
| 5. Input Validation Testing | empty, null, wrong type, oversized, invalid format |
| 6. Rate Limiting Testing | repeated login attempts |
| 7. Data Exposure Testing | password / internal fields in responses |
| 8. Security Misconfiguration Testing | stack traces, file paths, SQL in errors |
| 9. Vulnerability Retesting | re-runs the main exploits (use it after applying fixes) |

Then open `security_reports/security_assessment_report.md` and read the matching section: vulnerable code, request, actual response, root cause.

## Step 7: Apply the fixes

The fixes already exist in `secure_version/`. Compare a vulnerable file and its fixed twin side by side (for example in VS Code: select both files → *Compare Selected*). Every flaw is tagged `VULN-n` in the vulnerable code and `FIX-n` in the secure code.

The secure and vulnerable applications can remain running together. The Postman environment selects which pair is tested.

## Step 8: Retest the secure APIs

1. In Postman switch the environment to **API Security Lab - Secure**.
2. Run the whole collection again (or just **9. Vulnerability Retesting**). Tests now start with `SECURE:` and pass when the attack is **blocked**.
3. Try the attacks manually too, e.g. `POST /login` with `{"username":"admin'--","password":"x"}` now returns `401`.

Rate limiting note: the secure app allows 5 failed logins per minute per (IP, username); wait 60 s or restart the app to clear it.

## Optional: run the tests from the command line (Newman)

```
npm install -g newman
newman run postman_collection/API_Security_Lab.postman_collection.json -e postman_collection/API_Security_Lab_Vulnerable.postman_environment.json
newman run postman_collection/API_Security_Lab.postman_collection.json -e postman_collection/API_Security_Lab_Secure.postman_environment.json
```
(Each run against the matching running version.) Expected: 53 assertions pass in both modes.

## API reference

| Service | Method & path | Purpose | Auth |
|---|---|---|---|
| User | `POST /register` | create account | none |
| User | `POST /login` | get a JWT | none |
| User | `GET /me` | who am I (used by the Admin Service) | Bearer token |
| User | `GET /profile/<id>` | view profile | Bearer token |
| User | `PUT /profile/<id>` | update profile | Bearer token |
| User | `GET /search?q=` | search usernames | Bearer token (secure) |
| User | `/internal/users...` | used only by the Admin Service | `X-Service-Key` header |
| Admin | `GET /admin/users` | list all users | admin token |
| Admin | `GET /admin/users/<id>` | one user | admin token |
| Admin | `PUT /admin/users/<id>/role` | body `{"role":"admin"\|"user"}` | admin token |
| Admin | `DELETE /admin/users/<id>` | delete user | admin token |
| Both | `GET /health` | status | none |

## Troubleshooting

- **"Address already in use"**: another copy is already using that IP and port. Stop the duplicate service.
- **Everything returns 401 in Postman**: run folder *1. Normal API Testing* first so the tokens are saved (tokens in the secure version expire after 15 minutes).
- **`unable to open database file`**: run `python database/init_db.py` from the project root.
- **Strange results after many runs**: re-run `python database/init_db.py` and restart the apps.
- **Postman cannot connect**: use the version's loopback address (`127.0.0.1` for secure, `127.0.0.2` for vulnerable), not your LAN IP.
