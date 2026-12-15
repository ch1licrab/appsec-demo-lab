"""
Lumen Outfitters - INTENTIONALLY VULNERABLE demo storefront.

DO NOT deploy this on a public network. Every route below marked [VULN-Wxx]
contains a deliberate security flaw used to demonstrate security
scanners (DAST, SAST, WAF). See docs/VULNERABILITIES.md for the catalogue.
"""
import base64
import os
import pickle
import sqlite3
import subprocess

import requests
from flask import (Flask, g, make_response, redirect, render_template,
                   render_template_string, request, session, url_for)

from config import AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, FLASK_SECRET_KEY  # noqa: F401

app = Flask(__name__)
# [VULN-W09] Hardcoded, guessable session signing key (see config.py)
app.secret_key = FLASK_SECRET_KEY
# [VULN-W09] Session cookie without HttpOnly / Secure / SameSite
app.config.update(SESSION_COOKIE_HTTPONLY=False, SESSION_COOKIE_SECURE=False,
                  SESSION_COOKIE_SAMESITE=None)

DB_PATH = os.environ.get("DB_PATH", "/tmp/lumen.db")
FILES_DIR = os.path.join(os.path.dirname(__file__), "files")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
    DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS products;
    DROP TABLE IF EXISTS orders; DROP TABLE IF EXISTS reviews;
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT,
                        email TEXT, role TEXT, card_last4 TEXT);
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL, description TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, product_id INTEGER,
                         address TEXT, total REAL);
    CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT);
    INSERT INTO users VALUES (1,'admin','Adm1n!2024','admin@lumen.test','admin','4242');
    INSERT INTO users VALUES (2,'alice','alice123','alice@lumen.test','customer','1881');
    INSERT INTO users VALUES (3,'bob','bob123','bob@lumen.test','customer','0005');
    INSERT INTO products VALUES (1,'Trail Jacket',129.0,'Waterproof shell');
    INSERT INTO products VALUES (2,'Summit Boots',189.0,'Leather hiking boots');
    INSERT INTO products VALUES (3,'Base Layer',49.0,'Merino wool top');
    INSERT INTO orders VALUES (1001,2,1,'12 Elm St, Springfield',129.0);
    INSERT INTO orders VALUES (1002,3,2,'99 Oak Ave, Shelbyville',189.0);
    INSERT INTO orders VALUES (1003,1,3,'1 Admin Way, HQ',49.0);
    INSERT INTO reviews VALUES (1,1,'alice','Kept me dry on the ridge.');
    """)
    conn.commit()
    conn.close()


@app.context_processor
def inject_user():
    return {"current_user": session.get("username")}


@app.route("/")
def index():
    products = db().execute("SELECT * FROM products").fetchall()
    return render_template("index.html", products=products)


# [VULN-W01] SQL injection (string concatenation into a query)
# [VULN-W02] Reflected XSS (user input rendered with |safe in the template)
@app.route("/search")
def search():
    q = request.args.get("q", "")
    sql = "SELECT id, name, price, description FROM products WHERE name LIKE '%" + q + "%'"
    try:
        rows = db().execute(sql).fetchall()
        error = None
    except sqlite3.Error as exc:  # [VULN-W12] verbose DB error leaks query
        rows, error = [], f"{exc} -- query: {sql}"
    return render_template("search.html", q=q, rows=rows, error=error)


# [VULN-W03] SQL injection authentication bypass + plaintext passwords
@app.route("/login", methods=["GET", "POST"])
def login():
    message = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        sql = f"SELECT * FROM users WHERE username = '{u}' AND password = '{p}'"
        user = db().execute(sql).fetchone()
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(request.args.get("next") or url_for("index"))
        message = "Invalid credentials"
    return render_template("login.html", message=message)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


# [VULN-W04] Stored XSS in product reviews
@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    if request.method == "POST":
        db().execute("INSERT INTO reviews (product_id, author, body) VALUES (?,?,?)",
                     (pid, session.get("username", "guest"), request.form.get("body", "")))
        db().commit()
    prod = db().execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    reviews = db().execute("SELECT * FROM reviews WHERE product_id = ?", (pid,)).fetchall()
    return render_template("product.html", product=prod, reviews=reviews)


# [VULN-W05] IDOR: any logged-in user can read any order by changing the id
@app.route("/orders/<int:order_id>")
def order(order_id):
    if "user_id" not in session:
        return redirect(url_for("login", next=request.path))
    row = db().execute(
        "SELECT o.*, u.username, u.email, u.card_last4 FROM orders o "
        "JOIN users u ON u.id = o.user_id WHERE o.id = ?", (order_id,)).fetchone()
    if not row:
        return "Order not found", 404
    return render_template("order.html", order=row)


# [VULN-W06] SSRF: server fetches any URL the user supplies (incl. cloud metadata)
@app.route("/tools/fetch-image")
def fetch_image():
    url = request.args.get("url", "")
    if not url:
        return render_template("tool.html", title="Import product image", field="url",
                               placeholder="https://example.com/image.png", output=None)
    try:
        resp = requests.get(url, timeout=5)
        output = f"HTTP {resp.status_code}\n\n{resp.text[:4000]}"
    except Exception as exc:  # noqa: BLE001
        output = f"Error: {exc}"
    return render_template("tool.html", title="Import product image", field="url",
                           placeholder=url, output=output)


# [VULN-W07] OS command injection via shell=True
@app.route("/tools/ping")
def ping():
    host = request.args.get("host", "")
    output = None
    if host:
        output = subprocess.run("getent hosts " + host, shell=True,
                                capture_output=True, text=True, timeout=10).stdout
    return render_template("tool.html", title="Shipping carrier DNS check", field="host",
                           placeholder=host or "carrier.example.com", output=output)


# [VULN-W08] Path traversal in file download
@app.route("/download")
def download():
    name = request.args.get("file", "size-guide.txt")
    path = os.path.join(FILES_DIR, name)
    try:
        with open(path, "r", errors="replace") as fh:
            body = fh.read()
    except OSError as exc:
        return f"Cannot open {path}: {exc}", 404
    resp = make_response(body)
    resp.headers["Content-Type"] = "text/plain"
    return resp


# [VULN-W10] Open redirect
@app.route("/redirect")
def open_redirect():
    return redirect(request.args.get("next", "/"))


# [VULN-W11] Insecure deserialization: cart stored as a base64 pickle in a cookie
@app.route("/cart")
def cart():
    raw = request.cookies.get("cart")
    items = []
    if raw:
        items = pickle.loads(base64.b64decode(raw))
    resp = make_response(render_template("cart.html", items=items))
    if not raw:
        resp.set_cookie("cart", base64.b64encode(pickle.dumps(["Trail Jacket"])).decode())
    return resp


# [VULN-W13] Server-side template injection in the "gift message" preview
@app.route("/gift-preview")
def gift_preview():
    msg = request.args.get("msg", "Happy birthday!")
    return render_template_string("<h3>Your gift note</h3><p>" + msg + "</p>")


# [VULN-W12] Debug/diagnostic endpoint exposes environment and secrets
@app.route("/debug/env")
def debug_env():
    return {"env": dict(os.environ), "secret_key": app.secret_key}


@app.after_request
def headers(resp):
    # [VULN-W14] Missing security headers; server banner leaks stack versions
    resp.headers["Server"] = "Werkzeug/2.2.2 Python/3.11 LumenShop/0.9"
    resp.headers["X-Powered-By"] = "Flask 2.2.2"
    return resp


if __name__ == "__main__":
    init_db()
    # [VULN-W12] Flask debug mode (Werkzeug console) enabled
    app.run(host=os.environ.get("BIND", "127.0.0.1"), port=int(os.environ.get("PORT", 8080)),
            debug=os.environ.get("FLASK_DEBUG", "1") == "1")
