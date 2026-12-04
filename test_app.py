"""Automatic tests. Run:  python test_app.py

Uses a temporary database and a fake mailbox, so no real email is sent.
"""
import os
import smtplib
import tempfile
import time
import unittest
from unittest import mock

import database

folder = tempfile.mkdtemp()
database.INSTANCE_DIR = folder
database.DB_PATH = folder + "/test.db"

import app as secureauth  # noqa: E402  (must come after the lines above)
import mailer  # noqa: E402

PASSWORD = "Demo@1234"


class SecureAuthTests(unittest.TestCase):
    def setUp(self):
        for store in (secureauth.pending_logins, secureauth.active_sessions,
                      secureauth.failures, secureauth.locks, secureauth.next_email):
            store.clear()
        self.outbox = []  # (recipient, code) of every "sent" email
        patcher = mock.patch.object(
            secureauth, "send_otp_email",
            lambda to, name, code, lifetime: self.outbox.append((to, code)))
        patcher.start()
        self.addCleanup(patcher.stop)
        database.query("DELETE FROM login_activity")
        database.query("DELETE FROM users")
        self.client = secureauth.app.test_client()
        self.register()

    def post(self, url, **data):
        self.client.get("/")
        with self.client.session_transaction() as s:
            token = s.get("csrf")
        if token is None:  # visit a page with a form to create the token
            self.client.get("/login")
            with self.client.session_transaction() as s:
                token = s.get("csrf")
        data["csrf_token"] = token or ""
        return self.client.post(url, data=data, follow_redirects=True)

    def page(self, url):
        return self.client.get(url, follow_redirects=True).get_data(as_text=True)

    def register(self, username="student", email="student@example.com"):
        return self.post("/register", full_name="Test Student", email=email,
                         username=username, password=PASSWORD,
                         confirm_password=PASSWORD).get_data(as_text=True)

    def login(self, password=PASSWORD):
        return self.post("/login", username="student", password=password).get_data(as_text=True)

    def record(self):
        return next(iter(secureauth.pending_logins.values()))

    def code(self):
        return self.outbox[-1][1]

    def wrong_code(self):
        return f"{(int(self.code()) + 1) % 1_000_000:06d}"

    def break_email(self):
        def fail(*args):
            raise mailer.MailError("Could not reach Gmail.")
        return mock.patch.object(secureauth, "send_otp_email", fail)

    def verify(self, code):
        return self.post("/verify-otp", otp=code).get_data(as_text=True)

    def test_password_is_hashed(self):
        stored = database.find_by_username("student")["password_hash"]
        self.assertNotIn(PASSWORD, stored)

    def test_duplicates_rejected(self):
        self.assertIn("already taken", self.register("STUDENT", "other@example.com"))
        self.assertIn("already registered", self.register("other", "Student@Example.com"))

    def test_wrong_password_denied(self):
        self.assertIn("Invalid username or password", self.login("Wrong@1234"))
        self.assertFalse(secureauth.pending_logins)

    def test_password_lockout(self):
        for _ in range(5):
            self.login("Wrong@1234")
        self.assertIn("Too many failed attempts", self.login())

    def test_dashboard_needs_both_factors(self):
        self.assertIn("Welcome back", self.page("/dashboard"))
        self.login()
        self.assertIn("Verify your identity", self.page("/dashboard"))

    def test_success_then_logout(self):
        self.login()
        code = self.code()
        self.assertRegex(code, r"^\d{6}$")
        self.assertEqual(self.outbox[-1][0], "student@example.com")
        self.assertIn("VERIFIED", self.verify(code))
        self.assertFalse(secureauth.pending_logins)  # OTP destroyed
        cookie = self.client.get_cookie("session").value
        self.post("/logout")
        self.client.set_cookie("session", cookie)    # replay the old cookie
        self.assertIn("Welcome back", self.page("/dashboard"))

    def test_otp_hashed_and_never_shown(self):
        html = self.login()
        self.assertNotIn(self.code(), html)
        self.assertNotIn(self.code(), self.record().values())
        self.assertEqual(self.record()["otp_hash"], secureauth.hash_otp(self.code()))

    def test_email_failure_denies_access(self):
        with self.break_email():
            self.assertIn("Could not reach Gmail", self.login())
        self.assertFalse(secureauth.pending_logins)
        self.assertIn("Welcome back", self.page("/dashboard"))
        self.assertIn("Verify your identity", self.login())  # can retry at once

    def test_resend_failure_keeps_user_out(self):
        self.login()
        secureauth.next_email.clear()
        with self.break_email():
            self.assertIn("Could not reach Gmail", self.post("/resend-otp").get_data(as_text=True))
        self.assertIn("Verify your identity", self.page("/dashboard"))

    def test_login_cannot_flood_email(self):
        self.login()
        self.post("/logout")
        self.assertIn("requested recently", self.login())
        self.assertEqual(len(self.outbox), 1)

    def test_three_wrong_otps_block(self):
        self.login()
        self.assertIn("2 attempt(s) left", self.verify(self.wrong_code()))
        self.assertIn("1 attempt(s) left", self.verify(self.wrong_code()))
        self.assertIn("Access denied", self.verify(self.wrong_code()))
        self.assertIn("locked", self.login())
        self.assertIn("Welcome back", self.page("/dashboard"))

    def test_attempts_survive_new_login(self):
        self.login()
        self.verify(self.wrong_code())
        secureauth.next_email.clear()  # pretend 30 seconds passed
        self.login()
        self.assertIn("1 attempt(s) left", self.verify(self.wrong_code()))

    def test_expired_otp_denied(self):
        self.login()
        code = self.code()
        self.record()["otp_expires"] = time.time() - 1
        self.assertIn("expired", self.verify(code))
        self.assertIn("Verify your identity", self.page("/dashboard"))

    def test_resend_cooldown(self):
        self.login()
        self.assertIn("Please wait", self.post("/resend-otp").get_data(as_text=True))
        old = self.code()
        secureauth.next_email.clear()
        self.assertIn("new code", self.post("/resend-otp").get_data(as_text=True))
        if old != self.code():
            self.assertIn("Incorrect OTP", self.verify(old))
        self.assertIn("VERIFIED", self.verify(self.code()))

    def test_csrf_required(self):
        response = self.client.post("/login", data={"username": "student", "password": PASSWORD})
        self.assertEqual(response.status_code, 400)


class MailerTests(unittest.TestCase):
    ENV = {"GMAIL_ADDRESS": "sender@example.com", "GMAIL_APP_PASSWORD": "abcd efgh ijkl mnop"}

    def send(self):
        mailer.send_otp_email("user@example.com", "User", "123456", 60)

    def test_uses_starttls_before_login(self):
        with mock.patch.dict(os.environ, self.ENV), mock.patch("smtplib.SMTP") as smtp:
            self.send()
        smtp.assert_called_once_with("smtp.gmail.com", 587, timeout=15)
        server = smtp.return_value.__enter__.return_value
        self.assertEqual([c[0] for c in server.method_calls],
                         ["starttls", "login", "send_message"])
        server.login.assert_called_once_with("sender@example.com", "abcdefghijklmnop")

    def test_errors_become_friendly_messages(self):
        cases = [(smtplib.SMTPAuthenticationError(535, b"no"), "rejected the sender"),
                 (TimeoutError(), "Could not reach Gmail"),
                 (smtplib.SMTPServerDisconnected(), "stay connected")]
        for error, text in cases:
            with mock.patch.dict(os.environ, self.ENV), \
                    mock.patch("smtplib.SMTP", side_effect=error):
                with self.assertRaisesRegex(mailer.MailError, text):
                    self.send()

    def test_missing_settings(self):
        with mock.patch.dict(os.environ, {"GMAIL_ADDRESS": "", "GMAIL_APP_PASSWORD": ""}):
            with self.assertRaisesRegex(mailer.MailError, "not set up"):
                self.send()


if __name__ == "__main__":
    unittest.main()
