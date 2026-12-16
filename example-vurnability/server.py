#!/usr/bin/env python3
"""
Lab replica: "Blind SQL injection with conditional errors" (Oracle edition).

Mimics the PortSwigger Web Security Academy lab of the same name:

  * The front page reads the `TrackingId` cookie and splices its raw value
    into a SQL query:  SELECT * FROM tracking WHERE id = '<cookie>'
  * Query results are never returned, and the response does NOT change
    depending on whether the query returns rows.
  * If the query causes a SQL error, the server answers HTTP 500 with a
    generic custom error message. The 500-vs-200 difference is the oracle.

Oracle behaviour is emulated on top of SQLite so the documented payloads
work as-is:

  * a `dual` table exists, so `SELECT '' FROM dual` is valid;
  * `ROWNUM` is rewritten to SQLite's `rowid` pseudo-column;
  * a custom TO_CHAR() raises an error on NULL input, and SQLite evaluates
    1/0 to NULL, so `TO_CHAR(1/0)` triggers the oracle exactly like
    Oracle's divide-by-zero does.

The in-memory database holds a users(username, password) table. The
administrator account's password is 20 lowercase alphanumeric characters.
The database is rebuilt from scratch on every start.

VULNERABLE BY DESIGN. Local practice only - do not expose this to any
network you do not trust.
"""

import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8023"))

def generate_random_password(length=20):
    """Generate a random lowercase alphanumeric password."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))

# 20 lowercase alphanumeric characters (same shape as the real lab's secret)
ADMIN_PASSWORD = generate_random_password(20)

# Completion secret: freshly random at every server start.
# Revealed ONLY on the post-login congratulations page - never
# logged to stdout, so solving the lab is the only way to see it.
SECRET = "SOLVED-" + secrets.token_hex(16)

STYLE = """
<style>
body { font-family: sans-serif; margin: 2rem auto; max-width: 960px; color: #222; }
h1 { border-bottom: 2px solid #eee; padding-bottom: .5rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr)); gap: 1rem; }
.card { border: 1px solid #ddd; border-radius: 8px; padding: 1rem; }
.card h3 { margin: 0 0 .25rem; font-size: 1rem; }
.card h3 a { text-decoration: none; color: #222; }
.cat { color: #888; font-size: .8rem; margin: 0 0 .5rem; }
.price { font-weight: bold; margin: .25rem 0 .5rem; }
.btn { display: inline-block; background: #222; color: #fff; padding: .3rem .7rem;
       border-radius: 4px; text-decoration: none; font-size: .85rem; border: 0; cursor: pointer; }
nav a { margin-right: 1rem; }
</style>
"""

FRONT_PAGE = """<!doctype html>
<html><head><title>Acme Shop</title>__STYLE__</head>
<body>
<h1>Acme Shop</h1>
<nav><a href="/">Shop</a> <a href="/login">My account</a></nav>
<p>Welcome to our store! We set a tracking cookie to analyse traffic.</p>
<div class="grid">
__PRODUCTS__
</div>
</body></html>
"""

PRODUCT_PAGE = """<!doctype html>
<html><head><title>__NAME__ - Acme Shop</title>__STYLE__</head>
<body>
<h1>__NAME__</h1>
<nav><a href="/">Shop</a> <a href="/login">My account</a></nav>
<p class="cat">Category: __CATEGORY__</p>
<p class="price">&euro; __PRICE__</p>
<p>__DESCRIPTION__</p>
<p><button class="btn" onclick="alert('Demo shop - there is no real cart')">Add to cart</button></p>
</body></html>
"""


def render_front_page():
    with DB_LOCK:
        rows = DB.execute(
            "SELECT id, name, category, price FROM products ORDER BY id"
        ).fetchall()
    cards = []
    for pid, name, category, price in rows:
        cards.append(
            '<div class="card">'
            f'<h3><a href="/product/{pid}">{name}</a></h3>'
            f'<p class="cat">{category}</p>'
            f'<p class="price">&euro; {price:.2f}</p>'
            f'<a class="btn" href="/product/{pid}">View</a>'
            "</div>"
        )
    return (FRONT_PAGE
            .replace("__STYLE__", STYLE)
            .replace("__PRODUCTS__", "\n".join(cards)))


def render_product_page(pid, name, category, price, description):
    return (PRODUCT_PAGE
            .replace("__STYLE__", STYLE)
            .replace("__NAME__", name)
            .replace("__CATEGORY__", category)
            .replace("__PRICE__", f"{price:.2f}")
            .replace("__DESCRIPTION__", description))

LOGIN_PAGE = """<!doctype html>
<html><head><title>Log in</title></head>
<body>
<h1>Log in</h1>
<form method="post" action="/login">
<p>Username: <input name="username"></p>
<p>Password: <input type="password" name="password"></p>
<p><input type="submit" value="Log in"></p>
</form>
<p><a href="/">Back to shop</a></p>
</body></html>
"""

LOGIN_FAIL_PAGE = """<!doctype html>
<html><head><title>Log in</title></head>
<body>
<h1>Login failed</h1>
<p>Invalid username or password.</p>
<p><a href="/login">Try again</a></p>
</body></html>
"""

CONGRATS_PAGE = """<!doctype html>
<html><head><title>Congratulations</title></head>
<body>
<h1>Congratulations, you solved the lab!</h1>
<p>You are logged in as <b>administrator</b>.</p>
<p>Your completion secret (regenerated at every server start - only
solvers ever see it):</p>
<p><code id="secret">__SECRET__</code></p>
<p><a href="/logout">Log out</a></p>
</body></html>
"""

# Custom error message shown whenever the SQL query fails (HTTP 500).
# Deliberately generic: it must not leak the underlying database error.
ERROR_PAGE = """<!doctype html>
<html><head><title>Application error</title></head>
<body>
<h1>Application error</h1>
<p>An internal error occurred while processing your request.
Please try again later.</p>
</body></html>
"""

NOT_FOUND_PAGE = """<!doctype html>
<html><body><h1>Not found</h1></body></html>
"""

LOGOUT_PAGE = """<!doctype html>
<html><body><h1>Logged out</h1><p><a href="/">Back to shop</a></p></body></html>
"""

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB_LOCK = threading.Lock()


def _to_char(value):
    """Emulate Oracle's TO_CHAR: in Oracle 1/0 raises divide-by-zero.
    SQLite evaluates 1/0 to NULL, so we raise on NULL input instead."""
    if value is None:
        raise ValueError("ORA-01476: divisor is equal to zero")
    return str(value)


def init_db():
    DB.create_function("TO_CHAR", 1, _to_char)
    DB.execute("CREATE TABLE dual (id INTEGER)")
    DB.execute("INSERT INTO dual (id) VALUES (1)")
    # tracking rows must exist so the WHERE clause (and therefore the
    # injected subquery) is actually evaluated per request
    DB.execute("CREATE TABLE tracking (id TEXT, event TEXT)")
    DB.executemany(
        "INSERT INTO tracking (id, event) VALUES (?, ?)",
        [("xyz", "homepage"), ("abc", "product"), ("xyz", "login")],
    )
    DB.execute("CREATE TABLE users (username TEXT, password TEXT)")
    DB.execute(
        "INSERT INTO users (username, password) VALUES ('administrator', ?)",
        (ADMIN_PASSWORD,),
    )
    DB.execute(
        "INSERT INTO users (username, password) VALUES ('carlos', ?)",
        (generate_random_password(20),)
    )
    DB.execute(
        """CREATE TABLE products (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            price REAL NOT NULL,
            description TEXT NOT NULL
        )"""
    )
    DB.executemany(
        "INSERT INTO products (id, name, category, price, description) "
        "VALUES (?, ?, ?, ?, ?)",
        [
            (1, "Wireless Mouse", "Accessories", 29.90,
             "Ergonomic 2.4 GHz mouse with adjustable DPI and silent clicks."),
            (2, "Mechanical Keyboard", "Accessories", 89.00,
             "Tenkeyless board with hot-swap switches and PBT keycaps."),
            (3, '27" Monitor', "Displays", 249.00,
             "IPS panel, 165 Hz, HDR400, near-borderless design."),
            (4, "USB-C Hub", "Accessories", 39.50,
             "7-in-1 hub: HDMI, 3x USB-A, SD card reader, 100 W PD."),
            (5, "1080p Webcam", "Accessories", 49.00,
             "Full HD camera with built-in microphone and privacy shutter."),
            (6, "LED Desk Lamp", "Home Office", 24.90,
             "Dimmable lamp with three colour temperatures and USB port."),
            (7, "Noise-Cancelling Headphones", "Audio", 129.00,
             "Over-ear ANC headphones, 30 h battery, multipoint pairing."),
            (8, "Laptop Stand", "Home Office", 34.00,
             "Aluminium stand, height adjustable, fits 10-17 inch laptops."),
            (9, "Smart Speaker", "Audio", 79.99,
             "Voice-controlled speaker with room-filling sound."),
            (10, "Ergonomic Office Chair", "Home Office", 199.00,
             "Adjustable lumbar support, mesh back, 4D armrests."),
        ],
    )
    DB.commit()


def tracking_query(cookie_value):
    """THE VULNERABILITY: cookie value is concatenated raw into the SQL."""
    sql = f"SELECT * FROM tracking WHERE id = '{cookie_value}'"
    # emulate Oracle's ROWNUM pseudo-column on SQLite
    sql = re.sub(r"\bROWNUM\b", "rowid", sql, flags=re.IGNORECASE)
    with DB_LOCK:
        # results are intentionally discarded - the oracle is error-or-no-error
        DB.execute(sql)


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AcmeShop/1.0"

    def log_message(self, fmt, *args):
        print(f"[{self.command}] {self.path}")

    def _respond(self, status, html, headers=None):
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _tracking_id(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("TrackingId="):
                return part[len("TrackingId="):]
        return None

    def do_GET(self):
        if self.path == "/":
            tracking_id = self._tracking_id()
            headers = {}
            if tracking_id is None:
                tracking_id = "xyz"
                headers["Set-Cookie"] = "TrackingId=xyz; Path=/"
            try:
                tracking_query(tracking_id)
            except Exception as exc:
                print(f"    SQL error for TrackingId={tracking_id!r}: {exc}")
                self._respond(500, ERROR_PAGE)
                return
            self._respond(200, render_front_page(), headers)
        elif self.path.startswith("/product/"):
            try:
                pid = int(self.path[len("/product/"):])
            except ValueError:
                pid = -1
            with DB_LOCK:
                row = DB.execute(
                    "SELECT name, category, price, description "
                    "FROM products WHERE id = ?",
                    (pid,),
                ).fetchone()
            if row is None:
                self._respond(404, NOT_FOUND_PAGE)
            else:
                self._respond(200, render_product_page(pid, *row))
        elif self.path == "/login":
            self._respond(200, LOGIN_PAGE)
        elif self.path == "/logout":
            self._respond(200, LOGOUT_PAGE)
        else:
            self._respond(404, NOT_FOUND_PAGE)

    def do_POST(self):
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", 0))
            form = parse_qs(self.rfile.read(length).decode("utf-8"))
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            with DB_LOCK:
                row = DB.execute(
                    "SELECT password FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
            if row is not None and row[0] == password:
                self._respond(200, CONGRATS_PAGE.replace("__SECRET__", SECRET))
            else:
                self._respond(200, LOGIN_FAIL_PAGE)
        else:
            self._respond(404, NOT_FOUND_PAGE)


def main():
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), LabHandler)
    print(f"Vulnerable lab server listening on http://{HOST}:{PORT}")
    print("  /      front page (TrackingId cookie = SQL injection oracle)")
    print("  /login log in as 'administrator' to solve the lab")
    print("  (in-memory DB: restart to reset)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()