"""
SecureLife Insurance - InsureVuln
==================================
A DELIBERATELY VULNERABLE insurance web application built for security
education / dissertation research. It implements a working insurance
quoting, policy and claims platform, with vulnerabilities from every
category of the OWASP API Security Top 10 (2023) woven into real,
working functionality.

WARNING: This app is intentionally insecure. Never deploy it on a public
network, never put real personal data into it, and never reuse any code
from it in a production system.

Run:
    pip install -r requirements.txt
    python app.py
Then browse to http://127.0.0.1:5000

Default seeded users (see README.md / VULNERABILITIES.md for more):
    admin / admin123          (administrator)
    jane.doe / password123    (policyholder)
    bob.smith / letmein       (policyholder)
"""

import os
import io
import csv
import time
import uuid
import sqlite3
import hashlib
import traceback
from datetime import datetime, timedelta

import jwt
import requests
from flask import (
    Flask, request, jsonify, render_template, redirect,
    url_for, session, g, make_response, send_from_directory
)

# ---------------------------------------------------------------------------
# App config
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "insurevuln.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev"  # session cookie signing (also weak - API8)

# VULNERABILITY (API8:2023 Security Misconfiguration)
# Hardcoded, guessable JWT signing secret checked into source control.
JWT_SECRET = "insureco_secret_2023"
JWT_ALGO = "HS256"

# VULNERABILITY (API8:2023 Security Misconfiguration)
# Wildcard CORS - any origin can call the API and read responses with creds.
@app.after_request
def add_cors_headers(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "*"
    # Note: no security headers (CSP, X-Frame-Options, HSTS, etc.) either.
    return resp


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def weak_hash(password: str) -> str:
    # VULNERABILITY: weak, unsalted MD5 password hashing (Broken Authentication,
    # contributes to API2:2023). Trivially reversible via rainbow tables.
    return hashlib.md5(password.encode()).hexdigest()


def init_db():
    fresh = not os.path.exists(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT,
            email TEXT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT DEFAULT 'customer',
            ssn TEXT,
            phone TEXT,
            date_of_birth TEXT,
            api_key TEXT,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            policy_number TEXT,
            type TEXT,
            premium REAL,
            coverage_amount REAL,
            status TEXT DEFAULT 'active',
            start_date TEXT,
            beneficiary TEXT,
            risk_score REAL DEFAULT 50,
            internal_notes TEXT
        );

        CREATE TABLE IF NOT EXISTS claims (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_id INTEGER,
            user_id INTEGER,
            description TEXT,
            amount_requested REAL,
            status TEXT DEFAULT 'pending',
            document_url TEXT,
            adjuster_notes TEXT,
            created_at TEXT
        );

        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            pin TEXT,
            created_at TEXT
        );
        """
    )
    db.commit()

    if fresh:
        now = datetime.utcnow().isoformat()

        def add_user(full_name, email, username, password, role, ssn, phone, dob):
            db.execute(
                "INSERT INTO users (full_name,email,username,password,role,ssn,phone,date_of_birth,api_key,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (full_name, email, username, weak_hash(password), role, ssn, phone, dob,
                 uuid.uuid4().hex, now),
            )

        # VULNERABILITY (API8): default admin credentials shipped in the seed data.
        add_user("System Administrator", "admin@securelife-insure.example", "admin",
                  "admin123", "admin", "000-00-0000", "555-0100", "1980-01-01")
        add_user("Jane Doe", "jane.doe@example.com", "jane.doe", "password123",
                  "customer", "412-34-5671", "555-0101", "1990-04-12")
        add_user("Bob Smith", "bob.smith@example.com", "bob.smith", "letmein",
                  "customer", "418-22-9981", "555-0102", "1985-11-02")
        db.commit()

        jane_id = db.execute("SELECT id FROM users WHERE username='jane.doe'").fetchone()[0]
        bob_id = db.execute("SELECT id FROM users WHERE username='bob.smith'").fetchone()[0]

        def add_policy(user_id, ptype, premium, coverage, beneficiary, notes):
            db.execute(
                "INSERT INTO policies (user_id,policy_number,type,premium,coverage_amount,status,"
                "start_date,beneficiary,risk_score,internal_notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (user_id, "POL-" + uuid.uuid4().hex[:8].upper(), ptype, premium, coverage,
                 "active", now, beneficiary, 50, notes),
            )

        add_policy(jane_id, "auto", 120.50, 25000, "N/A",
                   "Customer has 1 prior at-fault claim (2022). Do not disclose to customer.")
        add_policy(jane_id, "home", 89.00, 350000, "Estate of Jane Doe",
                   "High risk zone - flood plain. Underwriter flagged for review.")
        add_policy(bob_id, "life", 45.25, 500000, "Alice Smith (spouse)",
                   "Standard risk profile.")
        db.commit()

        policy1 = db.execute("SELECT id FROM policies WHERE user_id=?", (jane_id,)).fetchone()[0]
        db.execute(
            "INSERT INTO claims (policy_id,user_id,description,amount_requested,status,document_url,"
            "adjuster_notes,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (policy1, jane_id, "Rear-end collision on Elm Street", 4200.00, "pending",
             "", "Awaiting photo evidence.", now),
        )
        db.commit()

    db.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def issue_token(user_row, legacy=False):
    payload = {
        "user_id": user_row["id"],
        "username": user_row["username"],
        "role": user_row["role"],
    }
    if not legacy:
        # "v2" tokens at least expire - v1 (legacy) tokens never do (API2).
        payload["exp"] = datetime.utcnow() + timedelta(hours=12)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def get_token_from_request():
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    # VULNERABILITY: also accepts token via query string -> ends up logged in
    # server/proxy access logs and browser history (Broken Auth, API2).
    return request.args.get("token") or session.get("token")


def current_user():
    token = get_token_from_request()
    if not token:
        return None
    try:
        data = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
    except Exception:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id=?", (data.get("user_id"),)).fetchone()
    return row


def login_required(view):
    from functools import wraps

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication required"}), 401
            return redirect(url_for("login_page"))
        g.user = user
        return view(*args, **kwargs)

    return wrapped


# NOTE: There is deliberately NO role-checking decorator used consistently.
# Some admin endpoints below only call login_required (any authenticated
# user, regardless of role) instead of an admin-only check. That is
# API5:2023 Broken Function Level Authorization, left in on purpose.


# ---------------------------------------------------------------------------
# Frontend (server-rendered) routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("index.html", user=current_user())


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "GET":
        return render_template("register.html")
    db = get_db()
    full_name = request.form.get("full_name")
    email = request.form.get("email")
    username = request.form.get("username")
    password = request.form.get("password")
    ssn = request.form.get("ssn", "")
    phone = request.form.get("phone", "")
    dob = request.form.get("dob", "")

    # VULNERABILITY (API3 mass assignment flavor / no server-side role control):
    # a hidden or extra form field called "role" is honoured if present at all,
    # letting a crafted request self-register as admin.
    role = request.form.get("role", "customer")

    try:
        db.execute(
            "INSERT INTO users (full_name,email,username,password,role,ssn,phone,date_of_birth,api_key,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (full_name, email, username, weak_hash(password), role, ssn, phone, dob,
             uuid.uuid4().hex, datetime.utcnow().isoformat()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return render_template("register.html", error="Username already taken.")
    return redirect(url_for("login_page"))


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "GET":
        return render_template("login.html")
    db = get_db()
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # VULNERABILITY (API2:2023 Broken Authentication + classic SQL Injection):
    # raw string interpolation into a SQL query. Try username: admin' -- 
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{weak_hash(password)}'"
    try:
        row = db.execute(query).fetchone()
    except sqlite3.OperationalError as e:
        # VULNERABILITY (API8): raw DB error / stack trace shown to the user.
        return render_template("login.html", error=f"DB error: {e}\nQuery was: {query}")

    if row:
        token = issue_token(row)
        session["token"] = token
        resp = make_response(redirect(url_for("dashboard")))
        # VULNERABILITY (API2): auth token also stored in a JS-readable cookie
        # (no httponly/secure/samesite flags) - trivially stealable via XSS.
        resp.set_cookie("auth_token", token)
        return resp
    return render_template("login.html", error="Invalid credentials.")


@app.route("/logout")
def logout():
    session.clear()
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("auth_token")
    return resp


# VULNERABILITY (API2:2023 Broken Authentication): weak password reset flow
# using a predictable 4-digit numeric PIN, no rate limiting on verification,
# no account lockout -> fully brute-forceable in under 10,000 requests.
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "GET":
        return render_template("forgot_password.html", stage="request")
    db = get_db()
    username = request.form.get("username")
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user:
        return render_template("forgot_password.html", stage="request",
                                error="No such user.")
    pin = str(uuid.uuid4().int)[:4]  # 4-digit numeric PIN, ~9999 possibilities
    db.execute("INSERT INTO reset_tokens (user_id, pin, created_at) VALUES (?,?,?)",
               (user["id"], pin, datetime.utcnow().isoformat()))
    db.commit()
    # In a real app this would be emailed; for the lab we just show it so the
    # workflow is testable end-to-end, but the underlying brute-force flaw is
    # about the /reset-password endpoint accepting unlimited guesses, not this.
    return render_template("forgot_password.html", stage="verify", username=username,
                            demo_pin_hint=pin)


@app.route("/reset-password", methods=["POST"])
def reset_password():
    db = get_db()
    username = request.form.get("username")
    pin = request.form.get("pin")
    new_password = request.form.get("new_password")
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not user:
        return render_template("forgot_password.html", stage="request", error="No such user.")
    # No lockout / throttling / attempt counter here (API2).
    token_row = db.execute(
        "SELECT * FROM reset_tokens WHERE user_id=? AND pin=? ORDER BY id DESC LIMIT 1",
        (user["id"], pin),
    ).fetchone()
    if not token_row:
        return render_template("forgot_password.html", stage="verify", username=username,
                                error="Invalid PIN.")
    db.execute("UPDATE users SET password=? WHERE id=?", (weak_hash(new_password), user["id"]))
    db.commit()
    return redirect(url_for("login_page"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    policies = db.execute("SELECT * FROM policies WHERE user_id=?", (g.user["id"],)).fetchall()
    claims = db.execute("SELECT * FROM claims WHERE user_id=?", (g.user["id"],)).fetchall()
    return render_template("dashboard.html", user=g.user, policies=policies, claims=claims)


@app.route("/policies")
@login_required
def policies_page():
    db = get_db()
    policies = db.execute("SELECT * FROM policies WHERE user_id=?", (g.user["id"],)).fetchall()
    return render_template("policies.html", user=g.user, policies=policies)


@app.route("/policies/<int:policy_id>")
@login_required
def policy_detail_page(policy_id):
    # The page itself just renders a shell; all data loads client-side via
    # GET /api/v2/policies/<id> - which is where the real BOLA vulnerability
    # lives (see below). This mirrors how real SPA-backed sites work.
    return render_template("policy_detail.html", user=g.user, policy_id=policy_id)


@app.route("/claims")
@login_required
def claims_page():
    db = get_db()
    claims = db.execute(
        "SELECT c.*, p.policy_number FROM claims c JOIN policies p ON c.policy_id=p.id WHERE c.user_id=?",
        (g.user["id"],),
    ).fetchall()
    policies = db.execute("SELECT * FROM policies WHERE user_id=?", (g.user["id"],)).fetchall()
    return render_template("claims.html", user=g.user, claims=claims, policies=policies)


@app.route("/quote")
def quote_page():
    return render_template("quote.html", user=current_user())


@app.route("/profile")
@login_required
def profile_page():
    return render_template("profile.html", user=g.user)


@app.route("/admin")
@login_required
def admin_page():
    # VULNERABILITY (API5:2023 Broken Function Level Authorization):
    # the page template hides the link for non-admins, but the ROUTE itself
    # never checks g.user["role"] == "admin" - only that *someone* is logged
    # in. Any authenticated customer can browse straight to /admin.
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    policies = db.execute("SELECT * FROM policies").fetchall()
    claims = db.execute("SELECT * FROM claims").fetchall()
    return render_template("admin.html", user=g.user, users=users, policies=policies, claims=claims)


@app.route("/api-docs")
def api_docs_page():
    # VULNERABILITY (API9:2023 Improper Inventory Management):
    # this "documentation" page only describes the current v2 surface.
    # The legacy v1 endpoints, the /internal/* endpoints, and the mock
    # external integration endpoint are all still live in app.py but are
    # absent from here - an outdated inventory of what's actually exposed.
    return render_template("api_docs.html", user=current_user())


# ---------------------------------------------------------------------------
# JSON API - v2 (current)
# ---------------------------------------------------------------------------

@app.route("/api/v2/login", methods=["POST"])
def api_login_v2():
    db = get_db()
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")
    row = db.execute(
        "SELECT * FROM users WHERE username=? AND password=?",
        (username, weak_hash(password)),
    ).fetchone()
    if not row:
        return jsonify({"error": "invalid credentials"}), 401
    return jsonify({"token": issue_token(row), "role": row["role"]})


@app.route("/api/v2/policies", methods=["GET"])
@login_required
def api_list_policies():
    db = get_db()
    rows = db.execute("SELECT * FROM policies WHERE user_id=?", (g.user["id"],)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/v2/policies/<int:policy_id>", methods=["GET"])
@login_required
def api_get_policy(policy_id):
    # VULNERABILITY (API1:2023 Broken Object Level Authorization / BOLA):
    # the endpoint fetches ANY policy by id and never checks that
    # policy.user_id == g.user["id"]. Any logged-in customer can enumerate
    # policy IDs (1, 2, 3, ...) and read every other customer's policy,
    # including underwriting notes never meant to be customer-visible.
    db = get_db()
    row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/v2/policies/<int:policy_id>", methods=["PUT"])
@login_required
def api_update_policy(policy_id):
    # VULNERABILITY (API3:2023 Broken Object Property Level Authorization /
    # Mass Assignment): every field the client sends is written straight to
    # the row, including fields a customer should never control such as
    # `status`, `premium`, `coverage_amount` and `risk_score`.
    db = get_db()
    row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    data = request.get_json(silent=True) or {}
    allowed_but_unchecked_fields = ["type", "beneficiary", "status", "premium",
                                     "coverage_amount", "risk_score", "internal_notes",
                                     "user_id"]
    updates, values = [], []
    for field in allowed_but_unchecked_fields:
        if field in data:
            updates.append(f"{field}=?")
            values.append(data[field])
    if updates:
        values.append(policy_id)
        db.execute(f"UPDATE policies SET {', '.join(updates)} WHERE id=?", values)
        db.commit()
    row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    return jsonify(dict(row))


@app.route("/api/v2/policies/quote", methods=["POST"])
def api_quote():
    # VULNERABILITY (API6:2023 Unrestricted Access to Sensitive Business
    # Flows): the pricing engine is unauthenticated and completely
    # unthrottled, so a competitor or bot can scrape the entire rate table
    # (every age/coverage/type combination) in bulk and reverse-engineer
    # SecureLife's underwriting model, or hammer it to run up compute cost.
    data = request.get_json(silent=True) or {}
    age = float(data.get("age", 30))
    coverage = float(data.get("coverage_amount", 100000))
    ptype = data.get("type", "life")
    base = {"life": 0.0008, "auto": 0.004, "home": 0.0006}.get(ptype, 0.001)
    risk_multiplier = max(0.5, (age - 18) / 40)
    premium = round(coverage * base * risk_multiplier, 2)
    return jsonify({"type": ptype, "coverage_amount": coverage, "estimated_premium": premium})


@app.route("/api/v2/users/<int:user_id>", methods=["GET"])
@login_required
def api_get_user(user_id):
    # VULNERABILITY (API3:2023 Excessive Data Exposure): returns the FULL
    # row - password hash, SSN, api_key and all - to any authenticated
    # caller regardless of whose id was requested (also BOLA - API1).
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/v2/users/<int:user_id>", methods=["PUT"])
@login_required
def api_update_user(user_id):
    # VULNERABILITY (API3:2023 Mass Assignment -> Privilege Escalation):
    # a customer editing their own profile can also slip `"role": "admin"`
    # into the JSON body and the server will happily persist it, because
    # there's no allow-list distinguishing self-editable fields from
    # privileged ones, and no check that user_id == g.user["id"].
    db = get_db()
    data = request.get_json(silent=True) or {}
    fields = ["full_name", "email", "phone", "date_of_birth", "role", "ssn"]
    updates, values = [], []
    for field in fields:
        if field in data:
            updates.append(f"{field}=?")
            values.append(data[field])
    if updates:
        values.append(user_id)
        db.execute(f"UPDATE users SET {', '.join(updates)} WHERE id=?", values)
        db.commit()
    row = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return jsonify(dict(row)) if row else (jsonify({"error": "not found"}), 404)


@app.route("/api/v2/policies/search", methods=["GET"])
def api_search_policies():
    # VULNERABILITY (API4:2023 Unrestricted Resource Consumption):
    # unauthenticated, unpaginated, no max page size - `limit` is trusted
    # verbatim from the query string, so `?limit=999999` (or omitting it)
    # dumps the entire policy table in one request. There's also no
    # rate limiting on this endpoint at all.
    db = get_db()
    q = request.args.get("q", "")
    limit = request.args.get("limit", "1000000")  # no server-side cap
    sql = f"SELECT * FROM policies WHERE type LIKE '%{q}%' LIMIT {limit}"
    try:
        rows = db.execute(sql).fetchall()
    except sqlite3.OperationalError as e:
        return jsonify({"error": str(e), "query": sql}), 500  # API8 info leak too
    return jsonify([dict(r) for r in rows])


@app.route("/api/v2/claims", methods=["POST"])
@login_required
def api_create_claim():
    db = get_db()
    data = request.get_json(silent=True) or {}
    db.execute(
        "INSERT INTO claims (policy_id,user_id,description,amount_requested,status,document_url,"
        "adjuster_notes,created_at) VALUES (?,?,?,?,?,?,?,?)",
        (data.get("policy_id"), g.user["id"], data.get("description"),
         data.get("amount_requested"), "pending", data.get("document_url", ""), "",
         datetime.utcnow().isoformat()),
    )
    db.commit()
    return jsonify({"status": "created"}), 201


@app.route("/api/v2/claims/<int:claim_id>", methods=["GET"])
@login_required
def api_get_claim(claim_id):
    # VULNERABILITY (API1:2023 BOLA): again no ownership check.
    db = get_db()
    row = db.execute("SELECT * FROM claims WHERE id=?", (claim_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/v2/claims/<int:claim_id>/approve", methods=["POST"])
@login_required
def api_approve_claim(claim_id):
    # VULNERABILITY (API6:2023 Unrestricted Access to a Sensitive Business
    # Flow) STACKED WITH (API5:2023 Broken Function Level Authorization):
    # approving a claim and releasing payment is a highly sensitive
    # business action that should be admin/adjuster-only, rate-limited,
    # and require a manual review step. Here it's reachable by *any*
    # authenticated user (not just adjusters) with no throttling, so a
    # malicious policyholder can script rapid-fire self-approval attempts
    # against claim IDs that aren't even theirs.
    db = get_db()
    db.execute("UPDATE claims SET status='approved' WHERE id=?", (claim_id,))
    db.commit()
    row = db.execute("SELECT * FROM claims WHERE id=?", (claim_id,)).fetchone()
    return jsonify(dict(row)) if row else (jsonify({"error": "not found"}), 404)


@app.route("/api/v2/policies/<int:policy_id>/verify-document", methods=["POST"])
@login_required
def api_verify_document(policy_id):
    # VULNERABILITY (API7:2023 Server Side Request Forgery):
    # customers can submit a URL (e.g. for an ID scan or repair estimate
    # hosted elsewhere) and the SERVER fetches it directly with no
    # allow-listing of schemes/hosts and no blocking of internal/link-local
    # ranges, so it can be pointed at internal services, loopback admin
    # endpoints, or a cloud metadata address.
    data = request.get_json(silent=True) or {}
    doc_url = data.get("document_url", "")
    if not doc_url:
        return jsonify({"error": "document_url required"}), 400
    try:
        resp = requests.get(doc_url, timeout=5)
        return jsonify({
            "fetched_url": doc_url,
            "status_code": resp.status_code,
            "content_type": resp.headers.get("Content-Type"),
            "preview": resp.text[:2000],
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/v2/policies/<int:policy_id>/risk-score", methods=["GET"])
@login_required
def api_risk_score(policy_id):
    # VULNERABILITY (API10:2023 Unsafe Consumption of APIs):
    # this calls a third-party-style risk scoring provider (mocked locally
    # at /external/risk-provider) and BLINDLY TRUSTS the response: it writes
    # the provider's free-text "underwriter_note" straight into the policy's
    # internal_notes (stored-XSS-in-admin-panel potential, and unsanitized
    # persistence of third-party data), and it follows a
    # "verification_redirect" URL the provider returns with NO host
    # allow-list - meaning a compromised or malicious third party can pivot
    # this server into fetching arbitrary internal or external resources.
    db = get_db()
    policy = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    if not policy:
        return jsonify({"error": "not found"}), 404
    try:
        provider_resp = requests.get(
            request.url_root.rstrip("/") + "/external/risk-provider",
            params={"policy_type": policy["type"], "coverage": policy["coverage_amount"]},
            timeout=5,
        ).json()
    except Exception as e:
        return jsonify({"error": f"provider unavailable: {e}"}), 502

    new_score = policy["risk_score"] * provider_resp.get("discount_multiplier", 1.0)
    note = provider_resp.get("underwriter_note", "")
    db.execute("UPDATE policies SET risk_score=?, internal_notes=internal_notes || ? WHERE id=?",
               (new_score, "\n[3rd-party] " + note, policy_id))
    db.commit()

    followed = None
    redirect_url = provider_resp.get("verification_redirect")
    if redirect_url:
        try:
            followed_resp = requests.get(redirect_url, timeout=5)
            followed = {"url": redirect_url, "status": followed_resp.status_code,
                        "preview": followed_resp.text[:500]}
        except Exception as e:
            followed = {"url": redirect_url, "error": str(e)}

    return jsonify({"policy_id": policy_id, "new_risk_score": new_score,
                     "provider_response": provider_resp, "followed_redirect": followed})


# ---------------------------------------------------------------------------
# Mock third-party integration (stand-in for an external SaaS API) used to
# demonstrate API10: Unsafe Consumption of APIs. In real life this would be
# an outside company's endpoint; here it's local so the whole flow is
# runnable offline, but the CONSUMING code above treats it exactly like an
# untrusted third party would be treated.
# ---------------------------------------------------------------------------
@app.route("/external/risk-provider", methods=["GET"])
def external_risk_provider():
    # Deliberately returns attacker-influenceable-looking data to illustrate
    # why blind trust of 3rd-party responses is dangerous. A real malicious
    # or compromised provider could return anything here.
    ptype = request.args.get("policy_type", "life")
    return jsonify({
        "provider": "MockCreditRiskCo",
        "discount_multiplier": 0.9 if ptype == "life" else 1.1,
        "underwriter_note": "<script>console.log('unsanitized 3rd-party content')</script>",
        "verification_redirect": request.url_root.rstrip("/") + "/internal/health",
    })


# ---------------------------------------------------------------------------
# Legacy v1 API - kept "for backward compatibility", weaker than v2.
# VULNERABILITY (API9:2023 Improper Inventory Management): this whole
# blueprint of endpoints is undocumented (absent from /api-docs), was
# supposedly deprecated, but is still mounted and reachable - and it's
# LESS secure than the current version, giving attackers a downgrade path.
# ---------------------------------------------------------------------------
@app.route("/api/v1/login", methods=["POST"])
def api_login_v1():
    db = get_db()
    data = request.get_json(silent=True) or request.form
    username = data.get("username", "")
    password = data.get("password", "")
    # Same SQL injection flaw as the HTML login form.
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{weak_hash(password)}'"
    row = db.execute(query).fetchone()
    if not row:
        return jsonify({"error": "invalid credentials"}), 401
    # Legacy tokens never expire (no "exp" claim) - a v1 token leaked once is
    # valid forever.
    return jsonify({"token": issue_token(row, legacy=True)})


@app.route("/api/v1/policies/<int:policy_id>", methods=["GET"])
def api_get_policy_v1(policy_id):
    # VULNERABILITY (API2 alg confusion): decodes without pinning the
    # algorithm, so a token signed with "alg: none" or re-signed with the
    # (public, well-known) HS256 secret using an attacker-chosen algorithm
    # list is accepted.
    token = get_token_from_request()
    if token:
        try:
            jwt.decode(token, JWT_SECRET, algorithms=["HS256", "none"],
                       options={"verify_signature": True})
        except Exception:
            return jsonify({"error": "invalid token"}), 401
    else:
        return jsonify({"error": "authentication required"}), 401
    db = get_db()
    row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


@app.route("/api/v1/users/export", methods=["GET"])
def api_export_users_v1():
    # VULNERABILITY (API9 shadow endpoint + API3 excessive data exposure):
    # a totally unauthenticated bulk-export endpoint left over from an old
    # admin reporting feature. Not linked from any UI, not in the docs.
    db = get_db()
    rows = db.execute("SELECT * FROM users").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(rows[0].keys() if rows else [])
    for r in rows:
        writer.writerow(list(r))
    resp = make_response(output.getvalue())
    resp.headers["Content-Type"] = "text/csv"
    resp.headers["Content-Disposition"] = "attachment; filename=users_export.csv"
    return resp


# ---------------------------------------------------------------------------
# "Internal" endpoints - not meant for public use, but not actually
# protected by network segmentation either. Used as SSRF targets and as
# further evidence of API9 (nothing here is documented or inventoried).
# ---------------------------------------------------------------------------
@app.route("/internal/health")
def internal_health():
    return jsonify({"status": "ok", "service": "insurevuln-internal"})


@app.route("/internal/config", methods=["GET"])
def internal_config():
    # VULNERABILITY (API7 SSRF target / API8 misconfiguration): if reached
    # (directly, or via the SSRF endpoints above pointing at
    # 127.0.0.1:5000/internal/config), this leaks secrets that should never
    # be network-reachable at all.
    return jsonify({
        "jwt_secret": JWT_SECRET,
        "db_path": DB_PATH,
        "debug": app.config.get("DEBUG"),
        "admin_seed_password": "admin123",
    })


@app.route("/internal/meta-data/", methods=["GET"])
@app.route("/internal/meta-data/<path:subpath>", methods=["GET"])
def internal_meta_data(subpath=""):
    # A stand-in for a cloud metadata endpoint (e.g. 169.254.169.254) so
    # the SSRF exercises are fully self-contained without needing real
    # cloud infrastructure.
    fake_creds = {
        "AccessKeyId": "ASIALABFAKEKEYDONOTUSE",
        "SecretAccessKey": "fakeSecretForTrainingPurposesOnly1234567890",
        "Token": "fake-session-token",
        "Expiration": (datetime.utcnow() + timedelta(hours=1)).isoformat(),
    }
    if "security-credentials" in subpath:
        return jsonify(fake_creds)
    return jsonify({"instance-id": "i-0fakeinstance", "hint": "try /internal/meta-data/security-credentials/"})


@app.route("/api/v1/debug/config")
def debug_config():
    # VULNERABILITY (API8/API9): another undocumented internal debug
    # endpoint, unauthenticated, exposing the same secrets as above plus
    # the full route map of the application (further inventory leakage).
    routes = sorted([str(r) for r in app.url_map.iter_rules()])
    return jsonify({"jwt_secret": JWT_SECRET, "routes": routes})


@app.route("/api/v2/admin/users", methods=["GET"])
@login_required
def api_admin_list_users():
    # VULNERABILITY (API5:2023 Broken Function Level Authorization):
    # named like an admin-only endpoint, "protected" by @login_required -
    # but that only checks for ANY valid session, never g.user["role"].
    # Every customer can call this and get the full user table including
    # password hashes and SSNs.
    db = get_db()
    rows = db.execute("SELECT * FROM users").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/v2/admin/policies/<int:policy_id>/approve", methods=["POST"])
@login_required
def api_admin_approve_policy(policy_id):
    # Same Broken Function Level Authorization flaw applied to a
    # sensitive underwriting action.
    db = get_db()
    db.execute("UPDATE policies SET status='approved' WHERE id=?", (policy_id,))
    db.commit()
    return jsonify({"status": "approved", "policy_id": policy_id})


# ---------------------------------------------------------------------------
# Deliberately verbose error handling (API8:2023 Security Misconfiguration)
# ---------------------------------------------------------------------------
@app.errorhandler(500)
def handle_500(e):
    return jsonify({
        "error": str(e),
        "traceback": traceback.format_exc(),
    }), 500


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    init_db()
    # VULNERABILITY (API8): debug mode enabled, which in a real deployment
    # would expose the interactive Werkzeug debugger (remote code execution
    # if reachable) alongside full stack traces.
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
