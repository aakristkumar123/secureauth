"""SecureAuth - Two-Factor Authentication with Gmail OTP (college PBL project)."""
import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import timedelta
from functools import wraps

from flask import (Flask, abort, flash, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import database as db
from mailer import MailError, send_otp_email

# ---------- Security settings ----------
OTP_LIFETIME = 60          # seconds an OTP stays valid
RESEND_COOLDOWN = 30       # seconds between OTP emails
MAX_OTP_ATTEMPTS = 3       # wrong OTPs allowed
MAX_LOGIN_ATTEMPTS = 5     # wrong passwords allowed
LOCKOUT_SECONDS = 120      # how long an account stays locked
PENDING_LIFETIME = 300     # time allowed to finish step 2


def load_secret_key():
    """Create a random secret key on first run and reuse it afterwards."""
    os.makedirs(db.INSTANCE_DIR, exist_ok=True)
    path = os.path.join(db.INSTANCE_DIR, "secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,      # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE="Lax",     # extra protection against CSRF
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
    MAX_CONTENT_LENGTH=16 * 1024,
)
db.init_db()

# ---------- Temporary data, kept only in server memory ----------
# Flask's session cookie is signed but NOT encrypted, so the user can read it.
# That is why OTP hashes and attempt counters are stored here, not in the cookie.
pending_logins = {}   # token -> password passed, waiting for OTP
active_sessions = {}  # token -> user id (fully verified)
failures = {}         # key -> number of wrong attempts
locks = {}            # key -> time when the lock ends
next_email = {}       # user id -> earliest time for another OTP email
OTP_HASH_KEY = secrets.token_bytes(32)  # new on every start, never saved
state_lock = threading.Lock()


def seconds_left(deadline):
    return max(0, math.ceil(deadline - time.time()))


def locked_for(key):
    return seconds_left(locks.get(key, 0))


def record_failure(key, limit):
    """Count a wrong attempt. Returns attempts left; locks the key at zero."""
    failures[key] = failures.get(key, 0) + 1
    left = limit - failures[key]
    if left <= 0:
        locks[key] = time.time() + LOCKOUT_SECONDS
        failures.pop(key)
    return max(0, left)


def new_otp():
    """A cryptographically secure random 6-digit code (000000 - 999999)."""
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(code):
    """Keyed hash (HMAC-SHA256). Without the secret key, a stolen hash is useless."""
    return hmac.new(OTP_HASH_KEY, code.encode(), hashlib.sha256).hexdigest()


def email_new_otp(user):
    """Email a fresh OTP and return only its hash. Raises MailError on failure."""
    code = new_otp()
    send_otp_email(user["email"], user["full_name"], code, OTP_LIFETIME)
    return hash_otp(code)


def mask_email(email):
    name, _, domain = email.partition("@")
    return f"{name[:2]}***@{domain}"


def get_pending():
    record = pending_logins.get(session.get("pending"))
    if record and time.time() > record["deadline"]:
        pending_logins.pop(session.pop("pending"), None)
        return None
    return record


def current_user():
    user_id = active_sessions.get(session.get("auth"))
    return db.find_by_id(user_id) if user_id else None


def login_required(view):
    """Only users who passed BOTH factors may open the page."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            if get_pending():
                flash("Enter your OTP to finish signing in.", "error")
                return redirect(url_for("verify_otp"))
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return view(user, *args, **kwargs)
    return wrapper


# ---------- CSRF protection and security headers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent.encode(), expected.encode()):
            abort(400)


@app.errorhandler(400)
def bad_request(_error):
    flash("Your form expired or was invalid. Please try again.", "error")
    return render_template("index.html"), 400


@app.after_request
def security_headers(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    if request.endpoint != "static":
        # Stops the Back button showing a private page after logout
        response.headers["Cache-Control"] = "no-store"
    return response


@app.context_processor
def inject_login_state():
    return {"logged_in": session.get("auth") in active_sessions}


# ---------- Pages ----------
@app.route("/")
def index():
    return render_template("index.html")


def validate_registration(name, email, username, password, confirm):
    errors = []
    if not 2 <= len(name) <= 60:
        errors.append("Full name must be 2 to 60 characters.")
    if len(email) > 120 or not re.fullmatch(
            r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}", email):
        errors.append("Enter a valid email address.")
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        errors.append("Username must be 3 to 20 letters, numbers or underscores.")
    if (not 8 <= len(password) <= 128
            or not re.search(r"[a-z]", password)
            or not re.search(r"[A-Z]", password)
            or not re.search(r"[0-9]", password)
            or not re.search(r"[^A-Za-z0-9]", password)):
        errors.append("Password needs 8+ characters with uppercase, lowercase, number and symbol.")
    if password != confirm:
        errors.append("Passwords do not match.")
    if not errors:
        if db.find_by_username(username):
            errors.append("That username is already taken.")
        if db.find_by_email(email):
            errors.append("That email is already registered.")
    return errors


@app.route("/register", methods=["GET", "POST"])
def register():
    form = {}
    if request.method == "POST":
        form = {k: request.form.get(k, "").strip() for k in ("full_name", "email", "username")}
        password = request.form.get("password", "")
        errors = validate_registration(form["full_name"], form["email"], form["username"],
                                       password, request.form.get("confirm_password", ""))
        if not errors:
            try:
                db.create_user(form["full_name"], form["email"].lower(), form["username"],
                               generate_password_hash(password))
                flash("Account created. You can now log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errors.append("That username or email is already registered.")
        for message in errors:
            flash(message, "error")
    return render_template("register.html", form=form)


# Used when the username does not exist, so both cases take similar time
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    username = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password or len(username) > 20 or len(password) > 128:
            flash("Enter a valid username and password.", "error")
            return render_template("login.html", username=username[:20])

        key = "password:" + username.lower()
        with state_lock:
            if locked_for(key):
                flash(f"Too many failed attempts. Try again in {locked_for(key)} seconds.", "error")
                return render_template("login.html", username=username)

            user = db.find_by_username(username)
            valid = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)

            if not (user and valid):
                left = record_failure(key, MAX_LOGIN_ATTEMPTS)
                if user:
                    db.log_activity(user["id"], "Wrong password", False, request.remote_addr)
                if left:
                    flash(f"Invalid username or password. {left} attempt(s) left.", "error")
                else:
                    flash(f"Too many failed attempts. Locked for {LOCKOUT_SECONDS} seconds.", "error")
                return render_template("login.html", username=username)

            failures.pop(key, None)
            otp_key = f"otp:{user['id']}"
            if locked_for(otp_key):
                flash(f"OTP verification is locked. Try again in {locked_for(otp_key)} seconds.", "error")
                return render_template("login.html", username=username)

            # First factor passed. Limit how often emails can be requested.
            user_id = user["id"]
            wait = seconds_left(next_email.get(user_id, 0))
            if wait:
                record = get_pending()
                if record and record["user_id"] == user_id and record["otp_hash"]:
                    flash("A code was already emailed to you.", "success")
                    return redirect(url_for("verify_otp"))
                flash(f"A code was requested recently. Try again in {wait} seconds.", "error")
                return render_template("login.html", username=username)
            next_email[user_id] = time.time() + RESEND_COOLDOWN  # reserve the slot

        # Send outside the lock so a slow network does not freeze other users
        try:
            otp_hash = email_new_otp(user)
        except MailError as error:
            with state_lock:
                next_email.pop(user_id, None)
            db.log_activity(user_id, "OTP email failed", False, request.remote_addr)
            flash(str(error), "error")
            return render_template("login.html", username=username)

        with state_lock:
            # Any earlier unfinished sign-in of this user becomes invalid
            for old in [t for t, r in pending_logins.items() if r["user_id"] == user_id]:
                del pending_logins[old]
            session.clear()  # prevents session fixation
            token = secrets.token_urlsafe(32)
            pending_logins[token] = {
                "user_id": user_id,
                "deadline": time.time() + PENDING_LIFETIME,
                "otp_hash": otp_hash,
                "otp_expires": time.time() + OTP_LIFETIME,
            }
            next_email[user_id] = time.time() + RESEND_COOLDOWN
            session["pending"] = token
        flash("Password verified. We emailed you a 6-digit code.", "success")
        return redirect(url_for("verify_otp"))
    return render_template("login.html", username=username)


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if current_user():
        return redirect(url_for("dashboard"))
    with state_lock:
        record = get_pending()
        if not record:
            flash("Please log in with your password first.", "error")
            return redirect(url_for("login"))
        otp_key = f"otp:{record['user_id']}"
        if locked_for(otp_key):
            pending_logins.pop(session.pop("pending"), None)
            flash(f"OTP verification is locked. Try again in {locked_for(otp_key)} seconds.", "error")
            return redirect(url_for("login"))

        if request.method == "POST":
            code = request.form.get("otp", "").strip()
            if not re.fullmatch(r"[0-9]{6}", code):
                flash("Enter all 6 digits of the OTP.", "error")
            elif record["otp_hash"] is None or time.time() >= record["otp_expires"]:
                record["otp_hash"] = None
                flash("This OTP has expired. Click Resend OTP.", "error")
            elif hmac.compare_digest(hash_otp(code), record["otp_hash"]):
                # Second factor passed. The pending record (and OTP hash) is deleted.
                user_id = record["user_id"]
                pending_logins.pop(session["pending"], None)
                failures.pop(otp_key, None)
                next_email.pop(user_id, None)
                session.clear()
                token = secrets.token_urlsafe(32)
                active_sessions[token] = user_id
                session["auth"] = token
                session.permanent = True
                db.log_activity(user_id, "Login successful", True, request.remote_addr)
                flash("Two-factor authentication successful.", "success")
                return redirect(url_for("dashboard"))
            else:
                left = record_failure(otp_key, MAX_OTP_ATTEMPTS)
                db.log_activity(record["user_id"], "Wrong OTP", False, request.remote_addr)
                if not left:
                    pending_logins.pop(session.pop("pending"), None)
                    db.log_activity(record["user_id"], "OTP blocked (3 wrong tries)", False,
                                    request.remote_addr)
                    flash(f"Access denied: 3 incorrect OTPs. Verification is blocked for "
                          f"{LOCKOUT_SECONDS} seconds.", "error")
                    return redirect(url_for("login"))
                flash(f"Incorrect OTP. {left} attempt(s) left.", "error")
            return redirect(url_for("verify_otp"))

        expires_in = seconds_left(record["otp_expires"]) if record["otp_hash"] else 0
        if not expires_in:
            record["otp_hash"] = None  # expired OTPs are destroyed
        user = db.find_by_id(record["user_id"])
        return render_template(
            "verify_otp.html",
            email=mask_email(user["email"]),
            expires_in=expires_in,
            resend_in=seconds_left(next_email.get(record["user_id"], 0)),
            attempts_left=MAX_OTP_ATTEMPTS - failures.get(otp_key, 0),
        )


@app.route("/resend-otp", methods=["POST"])
def resend_otp():
    with state_lock:
        record = get_pending()
        if not record:
            flash("Your sign-in session ended. Please log in again.", "error")
            return redirect(url_for("login"))
        user_id = record["user_id"]
        wait = seconds_left(next_email.get(user_id, 0))
        if wait:
            flash(f"Please wait {wait} seconds before resending.", "error")
            return redirect(url_for("verify_otp"))
        next_email[user_id] = time.time() + RESEND_COOLDOWN  # blocks double clicks

    try:
        otp_hash = email_new_otp(db.find_by_id(user_id))
    except MailError as error:
        # Nothing changes: no access is given and no new code becomes valid
        db.log_activity(user_id, "OTP email failed", False, request.remote_addr)
        flash(str(error), "error")
        return redirect(url_for("verify_otp"))

    with state_lock:
        # The old code is replaced; the wrong-attempt count is kept
        record["otp_hash"] = otp_hash
        record["otp_expires"] = time.time() + OTP_LIFETIME
        next_email[user_id] = time.time() + RESEND_COOLDOWN
    flash("A new code has been emailed. The old code no longer works.", "success")
    return redirect(url_for("verify_otp"))


@app.route("/dashboard")
@login_required
def dashboard(user):
    return render_template("dashboard.html", user=user,
                           last_login=db.previous_login(user["id"]),
                           activity=db.recent_activity(user["id"]))


@app.route("/logout", methods=["POST"])
def logout():
    was_logged_in = active_sessions.pop(session.get("auth"), None) is not None
    pending_logins.pop(session.get("pending"), None)
    session.clear()
    flash("You have been logged out securely." if was_logged_in else "Sign-in cancelled.", "success")
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
