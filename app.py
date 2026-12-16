"""
Kiosk 26 - absichtlich verwundbarer Lern-Shop (SQL-Injection Login-Bypass)

Nachbau des PortSwigger-Labs "SQL injection vulnerability allowing login bypass".
Ziel: Als Benutzer "administrator" einloggen, ohne das Passwort zu kennen.

NUR LOKAL ZU LERNZWECKEN BETREIBEN. Nicht ins Internet stellen!

Start:   python app.py
Öffnen:  http://127.0.0.1:8000
"""

import html
import secrets
import sqlite3
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = 8000

# --------------------------------------------------------------------------
# Datenbank (in-memory, wird bei jedem Start neu aufgebaut)
# --------------------------------------------------------------------------
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    """
    CREATE TABLE users (
        id       INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        password TEXT NOT NULL,
        email    TEXT
    );
    CREATE TABLE products (
        id          INTEGER PRIMARY KEY,
        name        TEXT,
        category    TEXT,
        price       REAL,
        emoji       TEXT,
        color       TEXT,
        description TEXT,
        released    INTEGER
    );
    """
)

ADMIN_PASSWORD = secrets.token_urlsafe(16)  # niemand kennt es :)
db.executemany(
    "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
    [
        ("administrator", ADMIN_PASSWORD, "admin@kiosk26.local"),
        ("wiener", "peter", "wiener@kiosk26.local"),
        ("carlos", "montoya", "carlos@kiosk26.local"),
    ],
)

PRODUCTS = [
    # name, kategorie, preis, emoji, farbe, beschreibung, released
    ("Rafffael", "Spezialitäten", 99.99, "🌟", "#f5c542",
     "Das legendäre Premium-Produkt. Limitierte Auflage, handverlesen, unvergleichlich. "
     "Wer Rafffael einmal hatte, will nichts anderes mehr. Nur echt mit drei f.", 1),
    ("Highland Single Malt 12y", "Alkohol", 42.90, "🥃", "#b5651d",
     "Rauchig, torfig, mit einem Hauch Vanille. Gereift in Ex-Bourbon-Fässern.", 1),
    ("Vodka Pure Ice", "Alkohol", 17.49, "🍸", "#9ad1ff",
     "Fünffach destilliert und eiskalt gefiltert. Perfekt für Cocktails.", 1),
    ("Rotwein Reserva 2019", "Alkohol", 12.99, "🍷", "#8b1e3f",
     "Kräftiger Tempranillo mit Noten von Kirsche und Eiche.", 1),
    ("Prosecco Frizzante", "Alkohol", 8.99, "🥂", "#f3e5ab",
     "Spritzig, fruchtig, ideal für jeden Anlass.", 1),
    ("Craft IPA 6er-Pack", "Alkohol", 11.50, "🍺", "#e8a33d",
     "Hopfig-bitteres India Pale Ale aus einer kleinen Brauerei.", 1),
    ("Jamaica Dark Rum", "Alkohol", 24.90, "🏴‍☠️", "#5a3a22",
     "Dunkler Rum mit Melasse, Karamell und tropischen Gewürzen.", 1),
    ("Gin Botanical", "Alkohol", 29.90, "🌿", "#6fbf73",
     "Wacholder, Gurke und Lavendel – der Gin für laue Sommerabende.", 1),
    ("Marlboro Red", "Zigaretten", 9.00, "🚬", "#d62828",
     "Der Klassiker. 20 Stück. Rauchen kann tödlich sein.", 1),
    ("Lucky Strike Blue", "Zigaretten", 8.60, "🚬", "#1d4e89",
     "Mild im Geschmack. 20 Stück. Rauchen verursacht Krebs.", 1),
    ("Camel Filters", "Zigaretten", 8.80, "🐪", "#c9a227",
     "Türkische Tabakmischung. 20 Stück. Rauchen schadet Ihnen und den Menschen in Ihrer Umgebung.", 1),
    ("Kubanische Zigarre", "Zigaretten", 19.90, "🌴", "#7a4b2a",
     "Handgerollt, kräftiges Aroma, für besondere Momente.", 1),
    ("Snus Ice Cool Mint", "Snus", 6.50, "❄️", "#4dd0e1",
     "Extra frisch, extra stark. 24 Portionen pro Dose.", 1),
    ("Snus Wild Berry", "Snus", 6.50, "🫐", "#7e57c2",
     "Fruchtige Beeren-Note, mittlere Stärke. 20 Portionen.", 1),
    ("Snus Original Brown", "Snus", 5.90, "🟤", "#795548",
     "Der traditionelle schwedische Snus, kräftig und würzig.", 1),
    ("Snus Citrus Blast", "Snus", 6.90, "🍋", "#fdd835",
     "Zitrus-Explosion für zwischendurch. 22 Portionen.", 1),
    ("Energy Drink XXL", "Getränke", 2.49, "⚡", "#76ff03",
     "0,5 Liter pure Energie. Nicht für Kinder geeignet.", 1),
    ("Feuerzeug Gold", "Zubehör", 3.99, "🔥", "#ffb300",
     "Nachfüllbares Sturmfeuerzeug im edlen Gold-Look.", 1),
    ("Chips Paprika", "Snacks", 1.99, "🥔", "#ff7043",
     "Knusprig, würzig, perfekt zum Bier.", 1),
    ("Geheimes Admin-Produkt", "Spezialitäten", 1337.00, "🔒", "#444444",
     "Dieses Produkt ist noch nicht veröffentlicht.", 0),
]
db.executemany(
    "INSERT INTO products (name, category, price, emoji, color, description, released) "
    "VALUES (?, ?, ?, ?, ?, ?, ?)",
    PRODUCTS,
)
db.commit()

SESSIONS: dict[str, str] = {}  # session_id -> username
SOLVED = {"value": False}


# --------------------------------------------------------------------------
# HTML-Templates
# --------------------------------------------------------------------------
CSS = """
:root{--bg:#0f1115;--card:#181b22;--card2:#1f232c;--text:#e9ecf1;--muted:#9aa3b2;
--accent:#ff6b35;--accent2:#f5c542;--ok:#2ecc71;--err:#ff4d4f;--border:#2a2f3a}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(1200px 600px at 10% -10%,#2a1a12 0%,transparent 60%),var(--bg);
color:var(--text);min-height:100vh}
a{color:inherit;text-decoration:none}
header{position:sticky;top:0;z-index:10;background:rgba(15,17,21,.85);backdrop-filter:blur(10px);
border-bottom:1px solid var(--border)}
.nav{max-width:1200px;margin:0 auto;display:flex;align-items:center;gap:24px;padding:14px 20px}
.logo{font-weight:800;font-size:22px;letter-spacing:-.5px}
.logo span{color:var(--accent)}
.nav .links{margin-left:auto;display:flex;gap:18px;color:var(--muted);font-size:15px}
.nav .links a:hover{color:var(--text)}
.banner{padding:10px 20px;text-align:center;font-weight:600}
.banner.solved{background:linear-gradient(90deg,#1e7e45,#2ecc71);color:#fff}
.banner.open{background:#2a1f12;color:var(--accent2);border-bottom:1px solid #3a2a14;font-weight:500;font-size:14px}
main{max-width:1200px;margin:0 auto;padding:30px 20px 60px}
.hero{display:flex;flex-wrap:wrap;align-items:center;gap:30px;padding:40px;border-radius:24px;
background:linear-gradient(135deg,#ff6b35 0%,#f5c542 100%);color:#1a1a1a;margin-bottom:34px}
.hero h1{font-size:44px;margin:0 0 8px;letter-spacing:-1px}
.hero p{margin:0;font-size:18px;opacity:.85}
.hero .big{font-size:90px;margin-left:auto}
.filters{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:26px}
.chip{padding:8px 16px;border-radius:999px;background:var(--card);border:1px solid var(--border);
color:var(--muted);font-size:14px}
.chip:hover,.chip.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:18px;overflow:hidden;
transition:transform .15s,box-shadow .15s;display:flex;flex-direction:column}
.card:hover{transform:translateY(-4px);box-shadow:0 12px 30px rgba(0,0,0,.4)}
.thumb{height:150px;display:flex;align-items:center;justify-content:center;font-size:64px}
.card .body{padding:16px;display:flex;flex-direction:column;gap:6px;flex:1}
.cat{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--muted)}
.name{font-weight:700;font-size:17px}
.price{margin-top:auto;font-weight:800;font-size:20px;color:var(--accent2)}
.featured{border:2px solid var(--accent2);box-shadow:0 0 25px rgba(245,197,66,.25)}
.badge{display:inline-block;background:var(--accent2);color:#1a1a1a;font-size:11px;font-weight:800;
padding:3px 8px;border-radius:6px;width:fit-content}
.detail{display:grid;grid-template-columns:1fr 1fr;gap:40px;align-items:start}
.detail .thumb{height:380px;font-size:160px;border-radius:24px}
.detail h1{font-size:38px;margin:6px 0 12px}
.detail p{color:var(--muted);line-height:1.6;font-size:17px}
.btn{display:inline-block;background:var(--accent);color:#fff;border:0;border-radius:12px;
padding:14px 26px;font-size:16px;font-weight:700;cursor:pointer}
.btn:hover{filter:brightness(1.1)}
.panel{max-width:420px;margin:30px auto;background:var(--card);border:1px solid var(--border);
border-radius:20px;padding:34px}
.panel h1{margin:0 0 20px;font-size:28px}
label{display:block;font-size:14px;color:var(--muted);margin:14px 0 6px}
input{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--border);
background:var(--card2);color:var(--text);font-size:15px}
input:focus{outline:2px solid var(--accent);border-color:transparent}
.panel .btn{width:100%;margin-top:22px}
.error{background:rgba(255,77,79,.12);border:1px solid var(--err);color:#ffb3b4;padding:10px 14px;
border-radius:10px;margin-bottom:10px;font-size:14px}
.hint{font-size:13px;color:var(--muted);margin-top:18px;text-align:center}
.warn{font-size:12px;color:var(--muted);margin-top:40px;text-align:center}
footer{border-top:1px solid var(--border);color:var(--muted);text-align:center;padding:24px;font-size:13px}
@media (max-width:760px){.detail{grid-template-columns:1fr}.hero{padding:26px}.hero h1{font-size:32px}
.hero .big{font-size:60px}.nav .links{gap:12px}}
"""


def page(title: str, body: str, user: str | None) -> str:
    if SOLVED["value"]:
        banner = '<div class="banner solved">🎉 Glückwunsch, du hast das Lab gelöst! Eingeloggt als administrator.</div>'
    else:
        banner = ('<div class="banner open">🧪 Lab: Diese Seite hat eine SQL-Injection-Schwachstelle im Login. '
                  'Logge dich als <b>administrator</b> ein.</div>')
    if user:
        account = (f'<a href="/my-account">👤 {html.escape(user)}</a>'
                   f'<a href="/logout">Logout</a>')
    else:
        account = '<a href="/my-account">👤 Mein Konto</a>'
    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} – Kiosk 26</title><style>{CSS}</style></head>
<body>
{banner}
<header><div class="nav">
  <a class="logo" href="/">Kiosk<span>26</span></a>
  <div class="links"><a href="/">Shop</a>{account}</div>
</div></header>
<main>{body}</main>
<footer>Kiosk 26 · Verkauf von Alkohol, Tabak &amp; Nikotin nur ab 18 Jahren ·
Absichtlich verwundbare Übungsumgebung</footer>
</body></html>"""


def product_card(p: sqlite3.Row) -> str:
    featured = p["name"] == "Rafffael"
    badge = '<span class="badge">⭐ BESTSELLER</span>' if featured else ""
    return f"""<a class="card{' featured' if featured else ''}" href="/product?productId={p['id']}">
  <div class="thumb" style="background:linear-gradient(135deg,{p['color']}55,{p['color']}22)">{p['emoji']}</div>
  <div class="body">{badge}
    <div class="cat">{html.escape(p['category'])}</div>
    <div class="name">{html.escape(p['name'])}</div>
    <div class="price">{p['price']:.2f} €</div>
  </div></a>"""


# --------------------------------------------------------------------------
# HTTP-Handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "Kiosk26/1.0"

    # --- helpers ---
    def current_user(self) -> str | None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie.get("session")
        return SESSIONS.get(sid.value) if sid else None

    def send_html(self, content: str, status: int = 200, headers: dict | None = None):
        data = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location: str, headers: dict | None = None):
        self.send_response(302)
        self.send_header("Location", location)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    # --- routing ---
    def do_GET(self):
        url = urlparse(self.path)
        qs = parse_qs(url.query)
        user = self.current_user()

        if url.path == "/":
            return self.home(qs, user)
        if url.path == "/product":
            return self.product(qs, user)
        if url.path == "/login":
            return self.login_page(user)
        if url.path == "/my-account":
            return self.my_account(user)
        if url.path == "/logout":
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            if "session" in cookie:
                SESSIONS.pop(cookie["session"].value, None)
            return self.redirect("/", {"Set-Cookie": "session=; Path=/; Max-Age=0"})
        self.send_html(page("Nicht gefunden", "<h1>404 – Nicht gefunden</h1>", user), 404)

    def do_POST(self):
        if urlparse(self.path).path != "/login":
            return self.send_html("Not found", 404)
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]

        # ==================================================================
        # !!! ABSICHTLICH VERWUNDBAR !!!
        # Die Benutzereingaben werden direkt in den SQL-String eingefügt.
        # Richtig wäre: db.execute("... WHERE username = ? AND password = ?", (username, password))
        # ==================================================================
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        print(f"[SQL] {query}")
        try:
            db.row_factory = sqlite3.Row
            row = db.execute(query).fetchone()
        except sqlite3.Error as e:
            print(f"[SQL-Fehler] {e}")
            return self.send_html(page("Fehler", "<h1>Internal Server Error</h1>", None), 500)

        if row is None:
            return self.login_page(None, error="Ungültiger Benutzername oder Passwort.")

        sid = secrets.token_hex(16)
        SESSIONS[sid] = row["username"]
        if row["username"] == "administrator":
            SOLVED["value"] = True
        self.redirect("/my-account", {"Set-Cookie": f"session={sid}; Path=/; HttpOnly"})

    # --- pages ---
    def home(self, qs, user):
        cat = qs.get("category", [None])[0]
        db.row_factory = sqlite3.Row
        cats = [r["category"] for r in db.execute(
            "SELECT DISTINCT category FROM products WHERE released = 1 ORDER BY category")]
        if cat:
            rows = db.execute(
                "SELECT * FROM products WHERE category = ? AND released = 1 "
                "ORDER BY name = 'Rafffael' DESC, id", (cat,)).fetchall()
        else:
            rows = db.execute(
                "SELECT * FROM products WHERE released = 1 ORDER BY name = 'Rafffael' DESC, id").fetchall()

        chips = f'<a class="chip{"" if cat else " active"}" href="/">Alle</a>' + "".join(
            f'<a class="chip{" active" if c == cat else ""}" href="/?category={html.escape(c)}">{html.escape(c)}</a>'
            for c in cats)
        body = f"""
<section class="hero">
  <div><h1>Dein Späti. Online.</h1>
  <p>Alkohol, Zigaretten, Snus und natürlich <b>Rafffael</b> – rund um die Uhr.</p></div>
  <div class="big">🛒</div>
</section>
<div class="filters">{chips}</div>
<div class="grid">{''.join(product_card(p) for p in rows)}</div>
<p class="warn">Abgabe von Alkohol, Tabak und Nikotinprodukten nur an Personen ab 18 Jahren.</p>"""
        self.send_html(page("Shop", body, user))

    def product(self, qs, user):
        pid = qs.get("productId", [""])[0]
        db.row_factory = sqlite3.Row
        p = db.execute("SELECT * FROM products WHERE id = ? AND released = 1", (pid,)).fetchone()
        if not p:
            return self.send_html(page("Nicht gefunden", "<h1>Produkt nicht gefunden</h1>", user), 404)
        body = f"""
<a href="/" class="chip" style="display:inline-block;margin-bottom:20px">← Zurück zum Shop</a>
<div class="detail">
  <div class="thumb" style="background:linear-gradient(135deg,{p['color']}77,{p['color']}22)">{p['emoji']}</div>
  <div>
    <div class="cat">{html.escape(p['category'])}</div>
    <h1>{html.escape(p['name'])}</h1>
    <div class="price" style="font-size:30px;margin-bottom:16px">{p['price']:.2f} €</div>
    <p>{html.escape(p['description'])}</p>
    <button class="btn" onclick="alert('Bitte zuerst einloggen 😉')">🛒 In den Warenkorb</button>
  </div>
</div>"""
        self.send_html(page(p["name"], body, user))

    def login_page(self, user, error: str | None = None):
        err = f'<div class="error">{html.escape(error)}</div>' if error else ""
        body = f"""
<div class="panel">
  <h1>Login</h1>
  {err}
  <form method="POST" action="/login">
    <label for="username">Benutzername</label>
    <input id="username" name="username" autocomplete="off" required>
    <label for="password">Passwort</label>
    <input id="password" name="password" type="password" required>
    <button class="btn" type="submit">Einloggen</button>
  </form>
  <p class="hint">Testkonto: wiener / peter</p>
</div>"""
        self.send_html(page("Login", body, user), 200 if not error else 200)

    def my_account(self, user):
        if not user:
            return self.redirect("/login")
        admin = ""
        if user == "administrator":
            admin = ('<p style="margin-top:18px">🔑 Du hast Admin-Rechte. '
                     'Der Login-Bypass per SQL-Injection hat funktioniert!</p>')
        body = f"""
<div class="panel">
  <h1>Mein Konto</h1>
  <p>Dein Benutzername ist: <b>{html.escape(user)}</b></p>
  {admin}
  <a class="btn" href="/logout" style="text-align:center">Logout</a>
</div>"""
        self.send_html(page("Mein Konto", body, user))

    def log_message(self, fmt, *args):
        print(f"[{self.address_string()}] {fmt % args}")


if __name__ == "__main__":
    print(f"Kiosk 26 läuft auf http://{HOST}:{PORT}")
    print("Ziel: Als 'administrator' einloggen (Passwort unbekannt).")
    HTTPServer((HOST, PORT), Handler).serve_forever()
