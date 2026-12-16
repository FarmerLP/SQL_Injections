"""
SQLi-Übungslab (lokal) — Flask-App mit ABSICHTLICHER SQL-Injection-Schwachstelle
im Kategorie-Filter, zum Üben von UNION-Attacken.

NUR FÜR LOKALES LERNEN GEDACHT. Niemals so im Internet deployen!

Start:
    python3 setup_db.py   # einmalig, erstellt lab.db
    python3 app.py        # startet Server auf http://127.0.0.1:5000
"""
from flask import Flask, request, render_template_string
import sqlite3
import os

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), "lab.db")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    return conn


PAGE_TEMPLATE = """
<!doctype html>
<html>
<head>
  <title>SQLi Übungslab</title>
  <style>
    body { font-family: sans-serif; max-width: 800px; margin: 40px auto; }
    .product { border: 1px solid #ccc; padding: 10px; margin-bottom: 8px; }
    .error { color: red; background: #fee; padding: 10px; border: 1px solid red; }
    nav a { margin-right: 15px; }
  </style>
</head>
<body>
  <nav>
    <a href="/">Shop</a>
    <a href="/login">Login</a>
  </nav>
  <h1>Shop — Kategorie: {{ category }}</h1>

  {% if error %}
    <div class="error"><strong>SQL-Fehler:</strong> {{ error }}</div>
  {% endif %}

  <form method="get" action="/filter">
    <input type="text" name="category" value="{{ category }}" size="50">
    <button type="submit">Filtern</button>
  </form>

  <hr>

  {% for row in rows %}
    <div class="product">
      {% for col in row %}
        <div>{{ col }}</div>
      {% endfor %}
    </div>
  {% endfor %}
</body>
</html>
"""

LOGIN_TEMPLATE = """
<!doctype html>
<html>
<head><title>Login</title></head>
<body style="font-family: sans-serif; max-width: 400px; margin: 60px auto;">
  <nav><a href="/">Shop</a> <a href="/login">Login</a></nav>
  <h1>Login</h1>
  {% if error %}<p style="color:red;">{{ error }}</p>{% endif %}
  {% if success %}<p style="color:green; font-weight:bold;">{{ success }}</p>{% endif %}
  <form method="post" action="/login">
    <input type="text" name="username" placeholder="Username"><br><br>
    <input type="password" name="password" placeholder="Password"><br><br>
    <button type="submit">Login</button>
  </form>
</body>
</html>
"""


@app.route("/")
def index():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT name, price FROM products")
    rows = cur.fetchall()
    conn.close()
    return render_template_string(PAGE_TEMPLATE, rows=rows, category="Alle", error=None)


@app.route("/filter")
def filter_category():
    category = request.args.get("category", "Gifts")

    # !!! ABSICHTLICH VERWUNDBAR — Nutzereingabe wird direkt in die Query eingebaut !!!
    query = f"SELECT name, price FROM products WHERE category = '{category}'"

    conn = get_conn()
    cur = conn.cursor()
    rows = []
    error = None
    try:
        cur.execute(query)
        rows = cur.fetchall()
    except sqlite3.Error as e:
        error = str(e)
    conn.close()

    return render_template_string(PAGE_TEMPLATE, rows=rows, category=category, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_TEMPLATE, error=None, success=None)

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # Login-Check läuft über alle Tabellen, die wie users_% heißen,
    # unabhängig vom zufälligen Suffix — simuliert eine reale Login-Prüfung.
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'users_%'")
    table = cur.fetchone()
    if not table:
        conn.close()
        return render_template_string(LOGIN_TEMPLATE, error="Keine Benutzertabelle gefunden.", success=None)

    table_name = table[0]
    cur.execute(f"PRAGMA table_info({table_name})")
    cols = [c[1] for c in cur.fetchall()]
    user_col = [c for c in cols if c.startswith("username_")][0]
    pass_col = [c for c in cols if c.startswith("password_")][0]

    cur.execute(
        f"SELECT * FROM {table_name} WHERE {user_col} = ? AND {pass_col} = ?",
        (username, password),
    )
    user = cur.fetchone()
    conn.close()

    if user and username == "administrator":
        return render_template_string(
            LOGIN_TEMPLATE, error=None,
            success="Login erfolgreich als administrator! Lab gelöst! 🎉"
        )
    elif user:
        return render_template_string(LOGIN_TEMPLATE, error=None, success=f"Login erfolgreich als {username}.")
    else:
        return render_template_string(LOGIN_TEMPLATE, error="Ungültige Zugangsdaten.", success=None)


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        print("Datenbank nicht gefunden — führe zuerst 'python3 setup_db.py' aus.")
    app.run(debug=True, port=5000)
