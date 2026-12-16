"""
Mortlake & Sons — Purveyors of Curious Goods
============================================
A deliberately vulnerable training shop, modeled on the PortSwigger Web Security
Academy lab "SQL injection attack, listing the database contents on Oracle".

THE VULNERABILITY (same class as the lab):
  The /filter?category=... parameter is concatenated DIRECTLY into an Oracle-style
  SQL query without sanitization:

      SELECT NAME, DESCRIPTION FROM PRODUCTS WHERE CATEGORY = '<user input>'

  * A single quote breaks the query  -> HTTP 500 (injection point)
  * The query returns exactly 2 text columns (ORDER BY 2 ok, ORDER BY 3 -> 500)
  * Results are reflected in the product table -> UNION-based data exfiltration
  * The users table has a RANDOM name/columns per database init (like the lab),
    so you must enumerate: user_tables -> user_tab_columns -> dump creds
  * Goal: log in as 'administrator' with the extracted password.

ORACLE COMPAT LAYER (so the exact lab payloads work on SQLite):
  * TABLE dual(dummy)                -> "FROM dual" works
  * VIEW user_tables(table_name)
  * VIEW all_tables(table_name)
  * VIEW user_tab_columns(table_name, column_name)
  * String concatenation: SQLite supports "||" like Oracle.

SAFETY: intentionally vulnerable. Binds to 127.0.0.1 only. Never expose it.

Usage:
  python app.py            # start on http://127.0.0.1:5000 (PORT env to change)
  python app.py --reset    # wipe shop.db and re-seed (new random table names)
"""

import os
import random
import secrets
import sqlite3
import string
import sys
from urllib.parse import quote_plus

from flask import (Flask, abort, redirect, render_template_string, request,
                   session, url_for)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shop.db")

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# --------------------------------------------------------------------------
# Seed data (original content — not copied from any lab)
# --------------------------------------------------------------------------

PRODUCTS = [
    # (name, description, category)
    ("The Weeping Hand Mirror",
     "A silver hand mirror that shows your reflection half a second late. "
     "If you watch closely, it is always slightly sadder than you are. "
     "Comes with a velvet hood. Do not wipe the inside.",
     "Cursed Relics"),
    ("Bone Dice of Saint Verell",
     "Cast from the finger bones of a martyred saint, these dice reliably "
     "show the number of days until something you dread happens. "
     "House rules forbid using them to settle card debts.",
     "Cursed Relics"),
    ("The Regret Compass",
     "A brass pocket compass that does not point north. It points, instead, "
     "toward whatever you regret most. Calibration is impossible by design. "
     "Returns within thirty days if unwinds backward.",
     "Cursed Relics"),
    ("The Unwritten Manuscript",
     "A leather folio whose pages remain blank until someone reads aloud from "
     "it. The text that appears is always true, always about the reader, and "
     "always slightly unflattering. Supplied with bookmark ribbon of dubious origin.",
     "Grimoires & Tomes"),
    ("Herbal Fables of the Moor",
     "A collection of plant lore in which the herbs describe themselves. "
     "Chamomile is melancholy. Nettle is litigious. Readers report being "
     "occasionally addressed by name. Third edition, revised and haunted.",
     "Grimoires & Tomes"),
    ("Ledger of Unsent Letters",
     "An account book containing every letter its previous owner never sent. "
     "The final entry is written in your handwriting. We are contractually "
     "obligated to tell you this. We tell you anyway.",
     "Grimoires & Tomes"),
    ("Bottled Morning Fog",
     "Harvested at dawn from the Lancashire fens, this stoppered jar contains "
     "one (1) genuine morning fog. Uncork it to restore a room to the feeling "
     "of a Saturday nobody kept. Fogs are perishable.",
     "Potions & Elixirs"),
    ("Grandmother's Clockwork Tonic",
     "A brass-plated bottle of amber liquid that ticks. Drunk slowly, it "
     "grants an hour of conversation with someone you have avoided thinking "
     "about. Side effects include nostalgia and the taste of tin.",
     "Potions & Elixirs"),
    ("Draught of the Quiet Mind",
     "Officially certified to silence intrusive thoughts for forty minutes. "
     "Unofficially certified to silence ALL thoughts for forty minutes. "
     "Do not operate machinery, pendulums, or séance boards while under the effect.",
     "Potions & Elixirs"),
    ("Planchette of the Walnut Martyr",
     "A polished walnut planchette that moves with remarkable enthusiasm. "
     "Instructions included, though the planchette has expressed a preference "
     "for answering without them. Sold with a gratis ring of salt.",
     "Séance Supplies"),
    ("Spirit Bell & Salt Ring Set",
     "A sterling spirit bell and a twelve-ounce ring of consecrated salt. "
     "The bell rings when approached, but only by people who mean it no harm. "
     "Children and dogs may therefore summon it freely.",
     "Séance Supplies"),
    ("Candle of Speaking Shadows",
     "Burns with a smokeless violet flame that casts shadows which mouth "
     "words in languages you almost remember. The shadows are polite. "
     "They apologize before speaking. Burn only in well-ventilated rooms.",
     "Séance Supplies"),
    ("The Two-Headed Taxidermy Raven",
     "A rare corvid preserved in the Victorian manner, mounted with two heads "
     "that disagree about everything. The left head is a pessimist. The right "
     "head owes money to someone. Both heads are excellent conversationalists.",
     "Oddities & Taxidermy"),
    ("Jar of Pickled Lightning",
     "A single bolt captured during the Storm of Every Bells, preserved in "
     "brine for a century. It still flickers when the jar is shaken. Do not "
     "shake the jar. We say this so you will want to shake the jar.",
     "Oddities & Taxidermy"),
    ("The Clockwork Canary",
     "A brass canary that sings four notes, none of them from this key. "
     "Winds once a week with the included crank. Keeps the mice company "
     "and, occasionally, the ghosts.",
     "Oddities & Taxidermy"),
]

CATEGORIES = ["All"] + [p[2] for p in PRODUCTS if p[2] not in ("All",)]
# preserve first-seen order, dedupe
seen = set()
CATEGORIES = ["All"]
for c in [p[2] for p in PRODUCTS]:
    if c not in seen:
        seen.add(c)
        CATEGORIES.append(c)

USERS = [
    "administrator",
    "walter",
    "agatha",
]

# --------------------------------------------------------------------------
# Templates
# --------------------------------------------------------------------------

BASE_CSS = """
  body { font-family: Georgia, 'Times New Roman', serif; background:#f4efe6;
         color:#2a2620; margin:0; }
  header { background:#241d18; color:#e8dcc8; padding:18px 32px; }
  header h1 { margin:0; font-size:26px; letter-spacing:1px; }
  header .sub { color:#b3a48c; font-size:13px; margin-top:4px; }
  nav { background:#3a2f26; padding:10px 32px; font-size:14px; }
  nav a { color:#e8dcc8; text-decoration:none; margin-right:18px; }
  nav a:hover { text-decoration:underline; }
  main { max-width:900px; margin:24px auto; padding:0 20px; }
  .filter-label { font-size:14px; color:#6b5d4f; margin-bottom:10px; }
  .filter-label a { color:#7a3b2e; margin-right:12px; text-decoration:none; }
  .filter-label a.active { font-weight:bold; text-decoration:underline; }
  table.products { width:100%; border-collapse:collapse; background:#fffdf8;
                   border:1px solid #d8cdb8; }
  table.products th { text-align:left; width:220px; vertical-align:top;
                      padding:14px 16px; border-bottom:1px solid #e4dac6;
                      font-size:16px; }
  table.products td { padding:14px 16px; border-bottom:1px solid #e4dac6;
                      font-size:14px; line-height:1.5; }
  .account { background:#fffdf8; border:1px solid #d8cdb8; padding:20px; }
  .congrats { background:#1d3a1d; color:#d9f0d9; border:1px solid #2e5a2e;
              padding:20px; margin-top:16px; }
  .congrats h2 { margin-top:0; }
  .flag { font-family: 'Courier New', monospace; font-size:18px; letter-spacing:1px;
          background:#0f240f; border:1px dashed #7ec97e; color:#b8f0b8;
          padding:12px 16px; margin:14px 0; }
  .error-box { background:#f7e2de; border:1px solid #c98d80; color:#6e2f22;
               padding:12px 16px; margin-bottom:16px; }
  form.login label { display:block; margin-top:12px; font-size:14px; }
  form.login input[type=text], form.login input[type=password] {
      width:320px; padding:8px; margin-top:4px; border:1px solid #c9bda5;
      background:#fffdf8; font-family:inherit; }
  form.login button { margin-top:16px; padding:8px 22px; background:#7a3b2e;
      color:#f4efe6; border:none; font-family:inherit; font-size:15px; cursor:pointer; }
  footer { text-align:center; color:#8a7c6a; font-size:12px; padding:30px; }
"""

PAGE_HEAD = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>{title} | Mortlake &amp; Sons</title>
<style>{css}</style></head>
<body>
<header>
  <h1>Mortlake &amp; Sons</h1>
  <div class="sub">Purveyors of curious goods &amp; oddities, est. 1847 &mdash; by appointment, after dusk</div>
</header>
<nav>
  <a href="{home_url}">Home</a>
  {account_link}
</nav>
<main>
"""

PAGE_FOOT = """
</main>
<footer>Mortlake &amp; Sons &mdash; training shop. Deliberately vulnerable. Do not deploy.</footer>
</body></html>"""


def account_link_html():
    if session.get("user"):
        return (f"<a href=\"{url_for('my_account')}\">My account</a>"
                f"<a href=\"{url_for('logout')}\">Log out</a>")
    return f"<a href=\"{url_for('login')}\">Log in</a>"


def render_page(title, body, status=200):
    html = (PAGE_HEAD.format(title=title, css=BASE_CSS,
                             home_url=url_for("home"),
                             account_link=account_link_html())
            + body + PAGE_FOOT)
    from flask import make_response
    resp = make_response(html)
    resp.status_code = status
    return resp


PRODUCT_TABLE = """
<section>
  <div class="filter-label">Refine your search:&nbsp; {links}</div>
  <table class="products">
    <tbody>
    {rows}
    </tbody>
  </table>
</section>
"""


def product_rows(rows):
    out = []
    for name, description in rows:
        out.append(f"<tr><th>{name}</th><td>{description}</td></tr>")
    return "\n".join(out)


def category_links(active):
    links = []
    for c in CATEGORIES:
        if c == "All":
            href = url_for("home")
        else:
            # URL-encode the value (& -> %26, space -> +) or the browser
            # truncates the category at the & when it parses the query string
            href = url_for("filter_category") + "?category=" + quote_plus(c)
        cls = ' class="active"' if c == active else ""
        links.append(f"<a{cls} href=\"{href}\">{c}</a>")
    return "&nbsp; ".join(links)


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

def rand_suffix():
    return "".join(random.choices(string.ascii_uppercase, k=6))


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def users_table_name():
    conn = get_db()
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'USERS_%' LIMIT 1"
    ).fetchone()
    conn.close()
    return row["name"] if row else None


def init_db(reset=False):
    if reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    if os.path.exists(DB_PATH):
        return  # already seeded
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # --- products (column names uppercase, Oracle-style) ---
    cur.execute("""
        CREATE TABLE PRODUCTS (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            NAME TEXT NOT NULL,
            DESCRIPTION TEXT NOT NULL,
            CATEGORY TEXT NOT NULL
        )
    """)
    cur.executemany(
        "INSERT INTO PRODUCTS (NAME, DESCRIPTION, CATEGORY) VALUES (?, ?, ?)",
        PRODUCTS,
    )

    # --- users table: RANDOM name + RANDOM column names, like the lab ---
    ut = "USERS_" + rand_suffix()
    un = "USERNAME_" + rand_suffix()
    pw = "PASSWORD_" + rand_suffix()
    cur.execute(f"""
        CREATE TABLE {ut} (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            {un} TEXT NOT NULL UNIQUE,
            {pw} TEXT NOT NULL,
            EMAIL TEXT
        )
    """)
    for username in USERS:
        password = secrets.token_urlsafe(15)  # ~20 chars, like the lab
        cur.execute(
            f"INSERT INTO {ut} ({un}, {pw}, EMAIL) VALUES (?, ?, ?)",
            (username, password, f"{username}@mortlake.example"),
        )

    # --- Oracle compatibility layer ---
    # dual: lets "... FROM dual" work like Oracle
    cur.execute("CREATE TABLE DUAL (DUMMY INTEGER)")
    cur.execute("INSERT INTO DUAL (DUMMY) VALUES (1)")

    # user_tables / all_tables: pretend data dictionary
    cur.execute("""
        CREATE VIEW USER_TABLES AS
        SELECT name AS TABLE_NAME FROM sqlite_master
        WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'DUAL'
    """)
    cur.execute("""
        CREATE VIEW ALL_TABLES AS
        SELECT name AS TABLE_NAME FROM sqlite_master
        WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
    """)

    # user_tab_columns: TABLE_NAME + COLUMN_NAME for every table
    try:
        cur.execute("""
            CREATE VIEW USER_TAB_COLUMNS AS
            SELECT m.name AS TABLE_NAME, p.name AS COLUMN_NAME
            FROM sqlite_master m, pragma_table_info(m.name) p
            WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
        """)
        cur.execute("SELECT COUNT(*) FROM USER_TAB_COLUMNS").fetchone()
    except sqlite3.Error:
        # fallback: build the view from literals if pragma-in-view is unsupported
        parts = []
        for t in ("PRODUCTS", ut):
            cols = [r[1] for r in cur.execute(f"PRAGMA table_info({t})")]
            for c in cols:
                parts.append(f"SELECT '{t}' AS TABLE_NAME, '{c}' AS COLUMN_NAME")
        cur.execute("DROP VIEW IF EXISTS USER_TAB_COLUMNS")
        cur.execute("CREATE VIEW USER_TAB_COLUMNS AS " + " UNION ALL ".join(parts))

    conn.commit()
    conn.close()
    print(f"[init] database seeded: users table = {ut} "
          f"(columns {un}, {pw}, EMAIL)")


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------

@app.route("/")
def home():
    conn = get_db()
    rows = conn.execute("SELECT NAME, DESCRIPTION FROM PRODUCTS ORDER BY ID").fetchall()
    conn.close()
    body = PRODUCT_TABLE.format(links=category_links("All"),
                                rows=product_rows([(r["NAME"], r["DESCRIPTION"]) for r in rows]))
    return render_page("Home", body)


@app.route("/filter")
def filter_category():
    category = request.args.get("category", "All")

    conn = get_db()
    try:
        # ==================================================================
        # VULNERABLE (deliberately): user input is concatenated straight into
        # the SQL query. This is the exact injection point of the lab.
        # Do NOT copy this pattern into real code — use parameterized queries:
        #     conn.execute("... WHERE CATEGORY = ?", (category,))
        # ==================================================================
        query = f"SELECT NAME, DESCRIPTION FROM PRODUCTS WHERE CATEGORY = '{category}'"
        rows = conn.execute(query).fetchall()
    except sqlite3.Error:
        conn.close()
        # The lab behaves the same way: a broken query => 500 Internal Server Error
        body = ("<section><h2>Internal Server Error</h2>"
                "<p>The server encountered an error while processing your request.</p></section>")
        return render_page("Internal Server Error", body, status=500)
    conn.close()

    body = PRODUCT_TABLE.format(links=category_links(category),
                                rows=product_rows([(r["NAME"], r["DESCRIPTION"]) for r in rows]))
    return render_page("Filtered goods", body)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        # CSRF check
        if request.form.get("csrf") != session.get("csrf"):
            abort(400)
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Login itself is SAFE (parameterized) — the only way in is the SQLi,
        # exactly like the lab.
        ut = users_table_name()
        un, pwcol = _user_columns(ut)
        conn = get_db()
        row = conn.execute(
            f"SELECT {un} FROM {ut} WHERE {un} = ? AND {pwcol} = ?",
            (username, password),
        ).fetchone()
        conn.close()
        if row:
            session["user"] = username
            session.pop("csrf", None)
            return redirect(url_for("my_account"))
        error = "Invalid username or password."
    token = session.get("csrf") or secrets.token_hex(16)
    session["csrf"] = token
    body = f"""
    <section class="account">
      <h2>Log in</h2>
      {f'<div class="error-box">{error}</div>' if error else ''}
      <form class="login" method="post" action="{url_for('login')}">
        <input type="hidden" name="csrf" value="{token}">
        <label>Username<br><input type="text" name="username"></label>
        <label>Password<br><input type="password" name="password"></label>
        <button type="submit">Log in</button>
      </form>
    </section>"""
    return render_page("Log in", body)


def _user_columns(ut):
    conn = get_db()
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({ut})")]
    conn.close()
    un = next(c for c in cols if c.startswith("USERNAME_"))
    pwcol = next(c for c in cols if c.startswith("PASSWORD_"))
    return un, pwcol


@app.route("/my-account")
def my_account():
    if not session.get("user"):
        return redirect(url_for("login"))
    username = session["user"]
    body = f"""
    <section class="account">
      <h2>My account</h2>
      <p>Username: {username}</p>
      <p>Email: {username}@mortlake.example</p>
    """
    if username == "administrator":
        body += """
      <div class="congrats">
        <h2>Congratulations, you solved the lab!</h2>
        <p class="flag">FLAG: you did it you hacked la main frame</p>
        <p>You enumerated the database through the category filter, found the
        users table, extracted the administrator's password, and logged in with it.</p>
      </div>
    """
    body += "</section>"
    return render_page("My account", body)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.errorhandler(404)
def not_found(e):
    return render_page("Not found", "<section><h2>Not found</h2></section>", status=404)


# --------------------------------------------------------------------------
# Entrypoint
# --------------------------------------------------------------------------

if __name__ == "__main__":
    reset = "--reset" in sys.argv
    init_db(reset=reset)
    port = int(os.environ.get("PORT", "5000"))
    print(f"[run] Mortlake & Sons listening on http://127.0.0.1:{port} "
          f"(localhost only — it is intentionally vulnerable)")
    app.run(host="127.0.0.1", port=port, debug=False)