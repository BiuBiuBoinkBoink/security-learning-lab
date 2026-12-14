"""
A tiny web-app backend, built two ways, on an in-memory SQLite database.

`VulnerableApp` builds SQL by pasting user input straight into the query
string -- the single most common cause of SQL injection. `SecureApp` runs the
identical features with parameterized queries, where user input can only ever
be data, never part of the command.

No real web server; these are the backend functions a login form and a product
search would call. Everything is stdlib `sqlite3`, fresh per instance.
"""

from __future__ import annotations

import sqlite3

SEED_USERS = [
    # username, password (plaintext here only to make the exfil obvious), role, api_token
    ("admin", "S3cureAdminPw!", "admin", "sk-live-admin-4471"),
    ("aisyah", "hunter2", "user", "sk-live-user-9a1e"),
]

SEED_PRODUCTS = [
    ("Firewall X100", "Stateful firewall for SMEs"),
    ("VPN Gateway", "Site-to-site VPN appliance"),
]


def _fresh_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (username TEXT, password TEXT, role TEXT, api_token TEXT)")
    db.execute("CREATE TABLE products (name TEXT, description TEXT)")
    db.executemany("INSERT INTO users VALUES (?,?,?,?)", SEED_USERS)
    db.executemany("INSERT INTO products VALUES (?,?)", SEED_PRODUCTS)
    db.commit()
    return db


class VulnerableApp:
    """String-concatenated SQL. Do not write apps like this."""

    def __init__(self):
        self.db = _fresh_db()

    def login(self, username: str, password: str) -> dict | None:
        # The classic mistake: the inputs become part of the SQL text.
        query = (
            "SELECT username, role FROM users "
            f"WHERE username = '{username}' AND password = '{password}'"
        )
        row = self.db.execute(query).fetchone()
        return {"username": row[0], "role": row[1]} if row else None

    def search_products(self, term: str) -> list[tuple]:
        query = f"SELECT name, description FROM products WHERE name LIKE '%{term}%'"
        return self.db.execute(query).fetchall()


class SecureApp:
    """Identical features, parameterized. Input is always data, never code."""

    def __init__(self):
        self.db = _fresh_db()

    def login(self, username: str, password: str) -> dict | None:
        row = self.db.execute(
            "SELECT username, role FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()
        return {"username": row[0], "role": row[1]} if row else None

    def search_products(self, term: str) -> list[tuple]:
        # The % wildcards wrap the *bound value*, not the query text.
        return self.db.execute(
            "SELECT name, description FROM products WHERE name LIKE ?",
            (f"%{term}%",),
        ).fetchall()
