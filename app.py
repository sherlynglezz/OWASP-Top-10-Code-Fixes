"""Local Flask demo for samples 2, 4 and 7, with user and admin roles."""
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from functools import wraps

import click
from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for

from passwords import hash_password, verify_password

USERNAME = re.compile(r"[A-Za-z0-9_]{1,32}")
SESSION_SECONDS = 30 * 60
RESET_SECONDS = 15 * 60
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin'))
);
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reset_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    action TEXT NOT NULL,
    address TEXT NOT NULL,
    window INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (action, address)
);
"""


def digest_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def valid_password(password):
    return 15 <= len(password) <= 128


def create_app():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("OWASP_DEMO_SECRET"),
        MAX_CONTENT_LENGTH=8192,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("OWASP_DEMO_HTTPS") == "1",
    )
    if not app.secret_key or len(app.secret_key) < 32:
        raise RuntimeError("Set OWASP_DEMO_SECRET to a securely generated value of at least 32 characters.")
    Path(app.instance_path).mkdir(mode=0o700, exist_ok=True)
    database = Path(app.instance_path) / "demo.sqlite3"
    dummy_hash = hash_password(secrets.token_urlsafe(32))

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(database)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_database(_error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    with app.app_context():
        db().executescript(SCHEMA)

    @app.cli.command("add-user")
    @click.argument("username")
    @click.argument("role", type=click.Choice(["user", "admin"]))
    @click.password_option()
    def add_user(username, role, password):
        """Create a local account and prompt for its password."""
        if not USERNAME.fullmatch(username) or not valid_password(password):
            raise click.ClickException("Use a valid username and a password of 15–128 characters.")
        credential = hash_password(password)
        try:
            with db() as connection:
                connection.execute(
                    "INSERT INTO users (username, role, password_hash) VALUES (?, ?, ?)",
                    (username, role, credential),
                )
        except sqlite3.IntegrityError as error:
            raise click.ClickException("That username already exists.") from error
        click.echo(f"Created {role} account {username}.")

    @app.cli.command("issue-reset")
    @click.argument("username")
    def issue_reset(username):
        """Issue a local recovery token after verifying the account owner."""
        account = db().execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if account is None:
            raise click.ClickException("Account not found.")
        token = secrets.token_urlsafe(32)
        with db() as connection:
            connection.execute(
                """INSERT INTO reset_tokens VALUES (?, ?, ?)
                   ON CONFLICT(user_id) DO UPDATE SET token_hash = excluded.token_hash,
                   expires = excluded.expires""",
                (digest_token(token), account["id"], int(time.time()) + RESET_SECONDS),
            )
        click.echo(token)

    @app.before_request
    def load_user_and_check_csrf():
        g.user = None
        session_token = session.get("auth")
        if session_token:
            g.user = db().execute(
                """SELECT users.id, users.username, users.role FROM auth_sessions
                   JOIN users ON users.id = auth_sessions.user_id
                   WHERE token_hash = ? AND expires > ?""",
                (digest_token(session_token), int(time.time())),
            ).fetchone()
        if request.method == "POST":
            expected = session.get("csrf")
            submitted = request.form.get("csrf", "")
            if not expected or not secrets.compare_digest(expected.encode(), submitted.encode()):
                abort(403)

    @app.after_request
    def private_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.add_template_global(csrf_token, name="csrf_token")

    def login_required(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            if g.user is None:
                abort(401)
            return view(*args, **kwargs)
        return guarded

    def throttle(action, limit):
        address = request.remote_addr or "unknown"
        window = int(time.time()) // 60
        with db() as connection:
            connection.execute("DELETE FROM attempts WHERE window < ?", (window,))
            count = connection.execute(
                """INSERT INTO attempts VALUES (?, ?, ?, 1)
                   ON CONFLICT(action, address) DO UPDATE SET count = count + 1
                   RETURNING count""",
                (action, address, window),
            ).fetchone()["count"]
        if count > limit:
            abort(429)

    @app.get("/")
    def home():
        return render_template("home.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        throttle("login", 10)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not USERNAME.fullmatch(username) or not valid_password(password):
            return render_template("login.html", error="Invalid username or password."), 401
        account = db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        candidate = account["password_hash"] if account else dummy_hash
        if not verify_password(password, candidate) or account is None:
            return render_template("login.html", error="Invalid username or password."), 401

        old_token = session.get("auth")
        token = secrets.token_urlsafe(32)
        with db() as connection:
            # Recheck the verified hash while inserting. A concurrent reset invalidates it.
            now = int(time.time())
            connection.execute("DELETE FROM auth_sessions WHERE expires <= ?", (now,))
            if old_token:
                connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (digest_token(old_token),))
            inserted = connection.execute(
                """INSERT INTO auth_sessions
                   SELECT ?, id, ? FROM users WHERE id = ? AND password_hash = ?""",
                (digest_token(token), now + SESSION_SECONDS, account["id"], candidate),
            ).rowcount
        if inserted != 1:
            return render_template("login.html", error="Invalid username or password."), 401
        session.clear()
        session["auth"] = token
        return redirect(url_for("home"), code=303)

    @app.post("/logout")
    @login_required
    def logout():
        with db() as connection:
            connection.execute("DELETE FROM auth_sessions WHERE token_hash = ?", (digest_token(session["auth"]),))
        session.clear()
        return redirect(url_for("home"), code=303)

    @app.get("/account/<int:user_id>")
    @login_required
    def get_account(user_id):
        # Sample 2. Authorize before lookup so other account IDs remain private.
        if g.user["id"] != user_id and g.user["role"] != "admin":
            abort(403)
        if not 1 <= user_id <= 2**63 - 1:
            abort(404)
        account = db().execute(
            "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if account is None:
            abort(404)
        return jsonify(dict(account))

    @app.get("/admin")
    @login_required
    def admin():
        if g.user["role"] != "admin":
            abort(403)
        accounts = db().execute("SELECT id, username, role FROM users ORDER BY id")
        return render_template("admin.html", accounts=accounts)

    @app.route("/reset-password", methods=["GET", "POST"])
    def reset_password():
        # Sample 7. The token identifies the account and authorizes the reset.
        if request.method == "GET":
            return render_template("reset.html")
        throttle("reset", 10)
        token = request.form.get("token", "")
        password = request.form.get("new_password", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token) or not valid_password(password):
            return render_template("reset.html", error="Check the reset token and password."), 400
        token_hash = digest_token(token)
        now = int(time.time())
        known = db().execute(
            "SELECT 1 FROM reset_tokens WHERE token_hash = ? AND expires > ?", (token_hash, now)
        ).fetchone()
        if known is None:
            return render_template("reset.html", error="Invalid or expired reset token."), 400
        new_hash = hash_password(password)
        with db() as connection:
            consumed = connection.execute(
                "DELETE FROM reset_tokens WHERE token_hash = ? AND expires > ? RETURNING user_id",
                (token_hash, int(time.time())),
            ).fetchone()
            if consumed is not None:
                user_id = consumed["user_id"]
                connection.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))
                connection.execute("DELETE FROM auth_sessions WHERE user_id = ?", (user_id,))
        if consumed is None:
            return render_template("reset.html", error="Invalid or expired reset token."), 400
        return redirect(url_for("login"), code=303)

    return app
