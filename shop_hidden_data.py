"""
Kiosk 26 - NACHTSCHICHT EDITION (ab 18)
Absichtlich verwundbarer Lern-Shop: SQL-Injection "retrieve hidden data".

Nachbau des PortSwigger-Labs
"SQL injection vulnerability in WHERE clause allowing retrieval of hidden data".

Ziel: Per SQL-Injection im Kategorie-Filter die versteckten (released = 0)
Produkte sichtbar machen.

Loesungsbeispiele (in die URL):
    /?category=Scherzartikel'--
    /?category=Scherzartikel' OR 1=1--

NUR LOKAL ZU LERNZWECKEN. Nicht ins Internet stellen!

Start:   python shop_hidden_data.py
Oeffnen: http://127.0.0.1:8001
"""

import html
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = 8001

# --------------------------------------------------------------------------
# Datenbank (in-memory, bei jedem Start neu)
# --------------------------------------------------------------------------
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    """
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

PRODUCTS = [
    # name, kategorie, preis, emoji, farbe, beschreibung, released
    # ----- SICHTBAR (released = 1) -----
    ("Rafffael", "Spezialitaeten", 99.99, "🌟", "#f5c542",
     "Das legendaere Premium-Produkt. Handverlesen, unvergleichlich. "
     "Wer Rafffael einmal hatte, will nichts anderes mehr. Nur echt mit drei f.", 1),
    ("Kater-Killer Notfall-Set", "Spezialitaeten", 7.99, "🤢", "#8bc34a",
     "Elektrolyte, Schmerztablette und ein boeser Blick fuer den Morgen danach. "
     "Weil 'nur ein Bier' noch nie gestimmt hat.", 1),
    ("Highland Single Malt 12y", "Alkohol", 42.90, "🥃", "#b5651d",
     "Rauchig, torfig, mit einem Hauch schlechter Entscheidungen.", 1),
    ("Wodka 'Letzte Warnung'", "Alkohol", 14.99, "🍸", "#9ad1ff",
     "Fuenffach destilliert, einfach gefiltert, garantiert kein Plan fuer morgen.", 1),
    ("Tequila Reue 0,7l", "Alkohol", 22.50, "🌵", "#c5a000",
     "Ein Glas zu wenig gibt's nicht. Mit Salz, Limette und spaeterer Panik.", 1),
    ("Craft IPA 'Hopfen & Chaos'", "Alkohol", 11.50, "🍺", "#e8a33d",
     "Hopfig, bitter, selbstbewusst - wie dein Ex.", 1),
    ("Marlboro Red", "Zigaretten", 9.00, "🚬", "#d62828",
     "Der Klassiker. 20 Stueck. Rauchen kann toedlich sein (steht da nicht ohne Grund).", 1),
    ("Lucky Strike Blue", "Zigaretten", 8.60, "🚬", "#1d4e89",
     "Mild im Geschmack, hart zur Lunge. 20 Stueck.", 1),
    ("Snus Ice Cool Mint", "Snus", 6.50, "❄️", "#4dd0e1",
     "Extra frisch, extra stark, extra 'warum zittert meine Lippe'. 24 Portionen.", 1),
    ("Snus Wild Berry", "Snus", 6.50, "🫐", "#7e57c2",
     "Fruchtige Beeren-Note mit Nikotin-Ohrfeige. 20 Portionen.", 1),
    ("Energy Drink 'Herzstolpern'", "Getraenke", 2.49, "⚡", "#76ff03",
     "0,5 Liter pure Energie. Enthaelt mehr Koffein als dein Montag.", 1),
    ("Feuerzeug Gold", "Zubehoer", 3.99, "🔥", "#ffb300",
     "Nachfuellbares Sturmfeuerzeug. Verschwindet garantiert innerhalb von 3 Tagen.", 1),
    ("Tiefkuehlpizza 'Diva'", "Snacks", 3.49, "🍕", "#ff7043",
     "Die 3-Uhr-nachts-Entscheidung, die du nicht bereust. Vielleicht.", 1),

    # ----- VERSTECKT (released = 0) -> nur per SQL-Injection sichtbar -----
    ("Pups-Kissen Deluxe", "Scherzartikel", 4.99, "💨", "#9c27b0",
     "Das klassische Furzkissen, jetzt mit Surround-Sound. Fuer Beerdigungen eher ungeeignet.", 0),
    ("Gummi-Huhn XXL", "Scherzartikel", 12.99, "🐔", "#ffca28",
     "Quietscht bei Beruehrung. Ideale Antwort auf jede dumme Frage im Meeting.", 0),
    ("Klobrillen-Alarm 3000", "Scherzartikel", 8.49, "🚽", "#00bcd4",
     "Loest beim Hinsetzen eine peinliche Durchsage aus. Der Mitbewohner wird dich lieben (nicht).", 0),
    ("Finger-weg-Keksdose", "Scherzartikel", 15.00, "🍪", "#795548",
     "Schreit 'FINGER WEG' sobald jemand den Deckel hebt. Endlich Frieden im Buero.", 0),
    ("Rache-Glitzer-Umschlag", "Scherzartikel", 6.66, "✨", "#e91e63",
     "Explodiert beim Oeffnen in einer Wolke aus Glitzer, die NIE wieder weggeht. "
     "Fuer Menschen, die du nicht mehr magst.", 0),
    ("Chef-Dartscheibe (Blanko)", "Scherzartikel", 19.90, "🎯", "#607d8b",
     "Foto selbst einkleben. Wir urteilen nicht.", 0),
    ("Geheimes Admin-Produkt", "Intern", 1337.00, "🔒", "#444444",
     "Dieses Produkt ist noch nicht veroeffentlicht. Du solltest das hier gar nicht lesen.", 0),
]
db.executemany(
    "INSERT INTO products (name, category, price, emoji, color, description, released) "
    "VALUES (?, ?, ?, ?, ?, ?, ?)",
    PRODUCTS,
)
db.commit()


# --------------------------------------------------------------------------
# HTML / CSS
# --------------------------------------------------------------------------
CSS = """
:root{--bg:#0e0b14;--card:#191320;--card2:#211829;--text:#f0eaf5;--muted:#a79bb5;
--accent:#ff2d78;--accent2:#ffd23f;--border:#2e2338}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:radial-gradient(1200px 600px at 90% -10%,#3a0f2a 0%,transparent 60%),var(--bg);
color:var(--text);min-height:100vh}
a{color:inherit;text-decoration:none}
header{position:sticky;top:0;z-index:10;background:rgba(14,11,20,.85);backdrop-filter:blur(10px);
border-bottom:1px solid var(--border)}
.nav{max-width:1200px;margin:0 auto;display:flex;align-items:center;gap:24px;padding:14px 20px}
.logo{font-weight:800;font-size:22px;letter-spacing:-.5px}
.logo span{color:var(--accent)}
.logo small{display:block;font-size:11px;letter-spacing:3px;color:var(--muted);font-weight:600}
.banner{padding:9px 20px;text-align:center;font-size:14px;background:#231020;color:var(--accent2);
border-bottom:1px solid #3a1830}
main{max-width:1200px;margin:0 auto;padding:30px 20px 60px}
.hero{display:flex;flex-wrap:wrap;align-items:center;gap:30px;padding:40px;border-radius:24px;
background:linear-gradient(135deg,#ff2d78 0%,#7b2ff7 100%);color:#fff;margin-bottom:30px}
.hero h1{font-size:42px;margin:0 0 8px;letter-spacing:-1px}
.hero p{margin:0;font-size:18px;opacity:.9}
.hero .big{font-size:90px;margin-left:auto}
.filters{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:22px}
.chip{padding:8px 16px;border-radius:999px;background:var(--card);border:1px solid var(--border);
color:var(--muted);font-size:14px}
.chip:hover,.chip.active{background:var(--accent);color:#fff;border-color:var(--accent)}
.count{color:var(--muted);font-size:14px;margin-bottom:18px}
.count b{color:var(--accent2)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:20px}
.card{background:var(--card);border:1px solid var(--border);border-radius:18px;overflow:hidden;
display:flex;flex-direction:column;transition:transform .15s,box-shadow .15s}
.card:hover{transform:translateY(-4px);box-shadow:0 12px 30px rgba(0,0,0,.5)}
.thumb{height:150px;display:flex;align-items:center;justify-content:center;font-size:64px}
.card .body{padding:16px;display:flex;flex-direction:column;gap:6px;flex:1}
.cat{font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--muted)}
.name{font-weight:700;font-size:17px}
.desc{font-size:13px;color:var(--muted);line-height:1.4}
.price{margin-top:auto;font-weight:800;font-size:20px;color:var(--accent2)}
.hidden-tag{display:inline-block;background:var(--accent);color:#fff;font-size:10px;font-weight:800;
padding:3px 8px;border-radius:6px;width:fit-content;text-transform:uppercase;letter-spacing:1px}
.featured{border:2px solid var(--accent2);box-shadow:0 0 25px rgba(255,210,63,.25)}
.sqlbox{margin-top:30px;background:#0b0810;border:1px solid var(--border);border-radius:12px;
padding:14px 16px;font-family:ui-monospace,Consolas,monospace;font-size:13px;color:#8be9a0;
overflow-x:auto}
.sqlbox .k{color:#ff79c6}
.warn{font-size:12px;color:var(--muted);margin-top:36px;text-align:center}
footer{border-top:1px solid var(--border);color:var(--muted);text-align:center;padding:24px;font-size:13px}
@media (max-width:760px){.hero{padding:26px}.hero h1{font-size:30px}.hero .big{font-size:56px}}
"""


def product_card(p: sqlite3.Row) -> str:
    featured = p["name"] == "Rafffael"
    tag = "" if p["released"] else '<span class="hidden-tag">🔓 versteckt</span>'
    return f"""<div class="card{' featured' if featured else ''}">
  <div class="thumb" style="background:linear-gradient(135deg,{p['color']}55,{p['color']}22)">{p['emoji']}</div>
  <div class="body">{tag}
    <div class="cat">{html.escape(p['category'])}</div>
    <div class="name">{html.escape(p['name'])}</div>
    <div class="desc">{html.escape(p['description'])}</div>
    <div class="price">{p['price']:.2f} €</div>
  </div></div>"""


def page(category: str | None, rows, sql: str, had_error: str | None) -> str:
    db.row_factory = sqlite3.Row
    cats = [r["category"] for r in db.execute(
        "SELECT DISTINCT category FROM products WHERE released = 1 ORDER BY category")]
    chips = f'<a class="chip{"" if category else " active"}" href="/">Alle</a>' + "".join(
        f'<a class="chip{" active" if c == category else ""}" href="/?category={html.escape(c)}">{html.escape(c)}</a>'
        for c in cats)

    hidden_shown = any(not r["released"] for r in rows)
    note = ""
    if hidden_shown:
        note = ('<div class="count">💥 <b>Treffer!</b> Hier tauchen versteckte Produkte auf, '
                'die eigentlich nicht veroeffentlicht sind.</div>')
    elif category:
        note = f'<div class="count">Kategorie: <b>{html.escape(category)}</b> · {len(rows)} Produkte</div>'
    else:
        note = f'<div class="count">Alle veroeffentlichten Produkte · {len(rows)}</div>'

    if had_error:
        cards = f'<div class="count">⚠️ SQL-Fehler: {html.escape(had_error)}</div>'
    else:
        cards = f'<div class="grid">{"".join(product_card(p) for p in rows)}</div>'

    sql_disp = html.escape(sql).replace("SELECT", '<span class="k">SELECT</span>') \
        .replace("WHERE", '<span class="k">WHERE</span>').replace("AND", '<span class="k">AND</span>')

    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kiosk 26 – Nachtschicht</title><style>{CSS}</style></head>
<body>
<div class="banner">🧪 Lab: Der Kategorie-Filter ist SQL-injectable. Mach die
<b>versteckten</b> Produkte sichtbar – z.&nbsp;B. <code>/?category=Scherzartikel'--</code></div>
<header><div class="nav">
  <a class="logo" href="/">Kiosk<span>26</span><small>NACHTSCHICHT · AB 18</small></a>
</div></header>
<main>
<section class="hero">
  <div><h1>Spät, laut, legal(ish).</h1>
  <p>Alkohol, Kippen, Snus, Scherzartikel und natürlich <b>Rafffael</b>. Bis die Sonne aufgeht.</p></div>
  <div class="big">🌃</div>
</section>
<div class="filters">{chips}</div>
{note}
{cards}
<div class="sqlbox">{sql_disp}</div>
<p class="warn">Abgabe von Alkohol, Tabak und Nikotin nur ab 18 Jahren.
Humor ab 18, Verstand ab Mitternacht optional.</p>
</main>
<footer>Kiosk 26 · Nachtschicht-Edition · Absichtlich verwundbare Übungsumgebung</footer>
</body></html>"""


# --------------------------------------------------------------------------
# HTTP-Handler
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "Kiosk26-Nacht/1.0"

    def do_GET(self):
        url = urlparse(self.path)
        if url.path not in ("/", ""):
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"404")
            return

        qs = parse_qs(url.query, keep_blank_values=True)
        category = qs.get("category", [None])[0]

        db.row_factory = sqlite3.Row
        if category is None:
            sql = "SELECT * FROM products WHERE released = 1"
            rows = db.execute(sql).fetchall()
            err = None
        else:
            # ==============================================================
            # !!! ABSICHTLICH VERWUNDBAR !!!
            # Die Kategorie aus der URL wird direkt in den SQL-String geklebt.
            # Richtig waere ein Platzhalter:
            #   "SELECT * FROM products WHERE category = ? AND released = 1"
            # ==============================================================
            sql = (f"SELECT * FROM products WHERE category = '{category}' "
                   f"AND released = 1")
            print(f"[SQL] {sql}")
            try:
                rows = db.execute(sql).fetchall()
                err = None
            except sqlite3.Error as e:
                rows = []
                err = str(e)
                print(f"[SQL-Fehler] {e}")

        body = page(category, rows, sql, err).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[{self.address_string()}] {fmt % args}")


if __name__ == "__main__":
    print(f"Kiosk 26 Nachtschicht laeuft auf http://{HOST}:{PORT}")
    print("Ziel: versteckte Produkte per SQL-Injection im Kategorie-Filter anzeigen.")
    print("Beispiel: http://127.0.0.1:8001/?category=Scherzartikel'--")
    HTTPServer((HOST, PORT), Handler).serve_forever()
