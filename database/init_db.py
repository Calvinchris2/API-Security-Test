"""
Database initialisation script (SQLite, dummy data only).

Usage (from the project root):
    python database/init_db.py              # creates BOTH databases
    python database/init_db.py vulnerable   # plain-text passwords
    python database/init_db.py secure       # hashed passwords

Running it again DELETES and recreates the database (a clean reset).
"""
import os
import sqlite3
import sys

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA = """
CREATE TABLE users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT UNIQUE NOT NULL,
    password       TEXT NOT NULL,
    email          TEXT,
    full_name      TEXT,
    phone          TEXT,
    role           TEXT NOT NULL DEFAULT 'user',
    account_status TEXT NOT NULL DEFAULT 'active',
    internal_notes TEXT,
    created_at     TEXT DEFAULT CURRENT_TIMESTAMP
);
"""

# username, password, email, full_name, phone, role, internal_notes   (DUMMY DATA)
USERS = [
    ("admin", "Admin@123", "admin@example.com", "Admin User", "555-0100", "admin", "Seed admin account (dummy)"),
    ("alice", "Alice@123", "alice@example.com", "Alice Johnson", "555-0101", "user", "Dummy note: VIP customer"),
    ("bob", "Bob@123", "bob@example.com", "Bob Smith", "555-0102", "user", "Dummy note: late payer"),
]


def build(name, hash_passwords):
    path = os.path.join(BASE_DIR, f"{name}_users.db")
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    for u, pw, email, full, phone, role, notes in USERS:
        stored = generate_password_hash(pw, method="pbkdf2:sha256") if hash_passwords else pw
        conn.execute(
            "INSERT INTO users (username, password, email, full_name, phone, role, internal_notes) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (u, stored, email, full, phone, role, notes),
        )
    conn.commit()
    conn.close()
    print(f"Created {path}  (passwords {'hashed' if hash_passwords else 'PLAIN TEXT'})")


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "both"
    if which in ("vulnerable", "both"):
        build("vulnerable", hash_passwords=False)
    if which in ("secure", "both"):
        build("secure", hash_passwords=True)
