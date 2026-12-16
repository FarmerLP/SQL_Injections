# example-vurnability: Blind SQL injection with conditional errors (lab replica)

A tiny, deliberately vulnerable web server (stdlib only, zero dependencies)
that replicates the PortSwigger Web Security Academy lab
"Blind SQL injection with conditional errors" (Oracle edition).

## Run

    python3 server.py                      # listens on 127.0.0.1:8023
    HOST=0.0.0.0 PORT=9000 python3 server.py   # override bind/port

The database is in-memory and rebuilt on every start (new request = same
data, but nothing persists across restarts).

The front page is a small demo shop (10 dummy products, product detail
pages under /product/<id>). A completion secret (`SOLVED-<32 hex chars>`)
is generated freshly at every server start and is displayed ONLY on the
congratulations page after logging in as administrator - it is never
logged to stdout, so solving the lab is the only way to see it.
solve.py extracts and prints it as proof of completion.

## The vulnerability

- GET / reads the `TrackingId` cookie (default `xyz`, set on first visit)
  and runs, with the cookie value concatenated raw:

      SELECT * FROM tracking WHERE id = '<cookie value>'

- Query results are discarded. Whether rows are returned or not makes
  NO difference to the response.
- If the query causes a SQL error -> HTTP 500 + generic custom error page.
  The 500-vs-200 status difference is the oracle.
- GET /login -> form. POST /login with username `administrator` and the
  extracted password -> "Congratulations, you solved the lab!".

## Oracle emulation (Oracle on SQLite)

The documented Oracle payloads work unchanged because:

- a `dual` table exists, so `SELECT '' FROM dual` is valid;
- `ROWNUM` is rewritten to SQLite's `rowid`;
- a custom `TO_CHAR()` raises on NULL, and SQLite evaluates `1/0` to NULL,
  so `TO_CHAR(1/0)` errors exactly like Oracle's divide-by-zero.

## Solve it manually (curl examples)

    # baseline: unclosed quote -> 500
    curl -s -o /dev/null -w '%{http_code}\n' -H "Cookie: TrackingId=xyz'" http://127.0.0.1:8023/
    # two quotes -> 200
    curl -s -o /dev/null -w '%{http_code}\n' -H "Cookie: TrackingId=xyz'" http://127.0.0.1:8023/
    # conditional error: password longer than 1 char?
    curl -s -o /dev/null -w '%{http_code}\n' \
      -H "Cookie: TrackingId=xyz'" http://127.0.0.1:8023/

Or use Burp Suite exactly as in the lab solution (Intruder payload list
a-z0-9 per character position).

## Automated solver (verifies the lab end-to-end)

    python3 solve.py [http://127.0.0.1:8023]

It replays every step of the official solution, extracts the 20-character
lowercase-alphanumeric administrator password, and logs in with it.

VULNERABLE BY DESIGN - local practice only, do not expose.