# app.py - INTENTIONALLY VULNERABLE. For local practice only. Do not deploy.
import os
import secrets
import sqlite3

from flask import Flask, request, make_response, redirect, url_for

app = Flask(__name__)
DB_PATH = "lab.db"
ADMIN_PASSWORD = secrets.token_urlsafe(16)  # random per run, printed at startup


def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("CREATE TABLE tracking (id INTEGER PRIMARY KEY, value TEXT)")
    cur.execute("INSERT INTO tracking (value) VALUES ('seed')")
    cur.execute("CREATE TABLE users (username TEXT, password TEXT)")
    cur.executemany(
        "INSERT INTO users (username, password) VALUES (?, ?)",
        [("administrator", ADMIN_PASSWORD), ("wiener", "peter")],
    )
    conn.commit()
    conn.close()


PAGE = """<!DOCTYPE html>
<html><head><title>Blind SQLi Lab</title></head>
<body>
<h1>Analytics Lab</h1>
{welcome}
<p><a href="/login">Login</a></p>
{user}
</body></html>"""


@app.route("/")
def index():
    tracking_id = request.cookies.get("TrackingId")
    welcome = ""

    if tracking_id:
        # VULNERABLE: the cookie value is concatenated straight into the SQL.
        query = f"SELECT value FROM tracking WHERE value = '{tracking_id}'"
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute(query).fetchall()
            if rows:
                welcome = "<p>Welcome back!</p>"
        except sqlite3.Error:
            pass  # errors are silently swallowed, as in the lab
        finally:
            conn.close()

    user = request.cookies.get("session_user", "")
    user_html = f"<p>Logged in as: {user}</p>" if user else ""

    resp = make_response(PAGE.format(welcome=welcome, user=user_html))
    if not tracking_id:
        resp.set_cookie("TrackingId", secrets.token_hex(8), httponly=True)
    return resp


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Login uses parameterized queries, so the flaw is only in the tracking cookie.
        conn = sqlite3.connect(DB_PATH)
        row = conn.execute(
            "SELECT username FROM users WHERE username = ? AND password = ?",
            (username, password),
        ).fetchone()
        conn.close()
        if row:
            resp = make_response(redirect(url_for("index")))
            resp.set_cookie("session_user", row[0], httponly=True)
            return resp
        error = "<p>Invalid username or password.</p>"

    return f"""<!DOCTYPE html>
<html><head><title>Login</title></head>
<body>
<h1>Login</h1>
{error}
<form method="post">
  <input name="username" placeholder="Username"><br>
  <input name="password" type="password" placeholder="Password"><br>
  <button type="submit">Log in</button>
</form>
<p><a href="/">Home</a></p>
</body></html>"""


if __name__ == "__main__":
    init_db()
    print(f"Lab running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
