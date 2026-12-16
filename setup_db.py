"""
Setup-Skript: erstellt die SQLite-Datenbank für das SQLi-Übungslab.
Erzeugt absichtlich eine Tabelle mit zufälligem Suffix (wie im echten PortSwigger-Lab),
damit man sie erst per UNION-Injection "entdecken" muss.
"""
import sqlite3
import random
import string
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "lab.db")

# Zufälliges Suffix, damit der Tabellenname nicht einfach zu erraten ist
suffix = "".join(random.choices(string.ascii_lowercase, k=6))
USERS_TABLE = f"users_{suffix}"
USERNAME_COL = f"username_{suffix}"
PASSWORD_COL = f"password_{suffix}"

# Suffix in einer Datei speichern, nur damit WIR (zum Nachschauen) wissen, was generiert wurde.
# In der echten Übung soll man es NICHT lesen, sondern per SQLi herausfinden!
with open(os.path.join(os.path.dirname(__file__), "_solution.txt"), "w") as f:
    f.write(f"Tabelle: {USERS_TABLE}\n")
    f.write(f"Spalten: {USERNAME_COL}, {PASSWORD_COL}\n")

if os.path.exists(DB_PATH):
    os.remove(DB_PATH)

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# Produkttabelle (das ist die Tabelle, die über den Kategorie-Filter angesprochen wird)
cur.execute("""
    CREATE TABLE products (
        id INTEGER PRIMARY KEY,
        name TEXT,
        category TEXT,
        price TEXT
    )
""")

products = [
    ("Giant Enter Key", "Gifts", "$10.50"),
    ("Dancing Unicorn", "Gifts", "$18.00"),
    ("I Heart SQLi T-Shirt", "Clothing", "$15.00"),
    ("Hoodie", "Clothing", "$42.00"),
    ("Coffee Mug", "Gifts", "$8.25"),
    ("Sticker Pack", "Stationery", "$3.00"),
]
cur.executemany("INSERT INTO products (name, category, price) VALUES (?, ?, ?)", products)

# Die "versteckte" Benutzertabelle mit zufälligem Namen
cur.execute(f"""
    CREATE TABLE {USERS_TABLE} (
        id INTEGER PRIMARY KEY,
        {USERNAME_COL} TEXT,
        {PASSWORD_COL} TEXT
    )
""")

users = [
    ("administrator", "".join(random.choices(string.ascii_letters + string.digits, k=12))),
    ("wiener", "peter123"),
    ("carlos", "montoya1"),
]
cur.executemany(f"INSERT INTO {USERS_TABLE} ({USERNAME_COL}, {PASSWORD_COL}) VALUES (?, ?)", users)

conn.commit()
conn.close()

print(f"Datenbank erstellt: {DB_PATH}")
print(f"(Lösung zum Nachschauen liegt in _solution.txt — aber versuch's erst per SQLi!)")
