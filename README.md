# SecureAuth – Two-Factor Authentication System

Cyber Security PBL project built with Python Flask, SQLite, HTML, CSS and JavaScript.
The OTP is emailed through Gmail SMTP. **College project, not a production service.**

## Setup on Windows (VS Code)

### 1. Create a Google App Password
1. Preferably use a separate Gmail account made for this project.
2. In that Google Account, turn on **2-Step Verification**.
3. Open https://myaccount.google.com/apppasswords and create one named `SecureAuth`.
4. Copy the 16-character password. If the option is missing, the account type or its security
   settings may not allow App Passwords (common with college or work accounts).

### 2. Create the `.env` file
Install Python 3.10 or newer (tick **Add python.exe to PATH**). In VS Code use
**File > Open Folder** on the `SecureAuth` folder, then open **Terminal > New Terminal**:

    copy .env.example .env

Open `.env`, enter your own values after each `=` and save (`Ctrl + S`).
The file must be named exactly `.env` and sit next to `app.py`.
Never share, screenshot or upload it.

### 3. Install and run

    py -m venv venv
    venv\Scripts\python -m pip install -r requirements.txt
    venv\Scripts\python app.py

Open http://127.0.0.1:5000. Stop with `Ctrl + C`. Restart after editing `.env`.
Register with a **real email inbox you can open**.

Run the tests (no real email is sent):

    venv\Scripts\python test_app.py

## Troubleshooting

| Message or problem | Fix |
|---|---|
| Email is not set up | Check the `.env` name and location, save it, restart |
| Gmail rejected the sender login | Use the App Password of the same account as `GMAIL_ADDRESS`; make a new one if you changed your Google password |
| Could not reach Gmail | Check internet; college Wi-Fi may block port 587, so try a mobile hotspot |
| Secure connection could not be made | Check the date and time, and antivirus email scanning |
| No email arrives | Check Spam and the registered address. A wrong address may bounce back to the sender inbox |
| `No module named dotenv` | Run the install command again |

## Files

| File | Purpose |
|---|---|
| `app.py` | Routes, password check, OTP, sessions, CSRF |
| `database.py` | SQLite tables and queries |
| `mailer.py` | Sends the OTP through Gmail |
| `.env` | Your Gmail credentials (private, you create it) |
| `templates/` | HTML pages |
| `static/` | CSS and JavaScript |
| `test_app.py` | 18 automatic tests |
| `instance/` | Database and secret key (created on first run, do not share) |

## How authentication works

1. **Register:** input is validated on the server and the password is saved only as a salted hash.
2. **Factor 1 (something you know):** the password is checked against the hash.
3. **OTP:** `secrets.randbelow` creates a 6-digit code and `smtplib` emails it over STARTTLS.
   Only an HMAC-SHA256 hash is kept, in server memory. It expires 60 seconds after sending.
   If sending fails, no code is accepted and no access is given.
4. **Factor 2:** the code must match, be unexpired and have attempts left.
5. **Access:** the OTP is destroyed, a new session is created and the dashboard opens.
6. **Logout:** the session is removed on the server, so an old cookie cannot be reused.

| Rule | Value |
|---|---|
| OTP lifetime | 60 seconds |
| Gap between OTP emails | 30 seconds |
| Wrong OTPs allowed | 3, then locked for 120 seconds |
| Wrong passwords allowed | 5, then locked for 120 seconds |
| Time to finish step 2 | 5 minutes |
| Session lifetime | 15 minutes of inactivity |

Resending an OTP or logging in again does **not** reset the wrong-OTP count.

## Faculty demonstration (about 5 minutes)

Register beforehand or live, using a real email inbox you can open and a made-up password such as `Demo@1234`.

| # | Do this | Show this |
|---|---|---|
| 1 | Show the Home page (keep your inbox ready) | What 2FA is and the three steps |
| 2 | Register, then try the same username again | Validation and duplicate prevention |
| 3 | Open `/dashboard` while logged out | Redirected to Login |
| 4 | Enter a wrong password | Access denied |
| 5 | Enter the correct password, then open `/dashboard` | Password alone is not enough |
| 6 | Enter a wrong OTP once | Denied, 2 attempts left |
| 7 | Wait 60 seconds, enter the emailed code | Expired. Then click **Resend OTP** |
| 8 | Enter the newest emailed code | Dashboard shows VERIFIED and the activity log |
| 9 | Logout, press the browser Back button | Dashboard stays closed |
| 10 | Log in again and enter 3 wrong OTPs (do this last) | Blocked for 120 seconds |

To show password hashing:

    venv\Scripts\python -c "import database as d; [print(r['username'], r['password_hash']) for r in d.query('SELECT * FROM users')]"

## Likely viva questions

- **Why hash instead of encrypt?** Hashing is one-way; the original password is not recoverable from it by decryption.
- **Why `secrets` and not `random`?** `random` is predictable; `secrets` is made for security.
- **Why is the OTP not in the session cookie?** Flask cookies are signed, not encrypted, so users can read them.
- **Why HMAC for the OTP?** A plain hash of 6 digits can be guessed by trying all one million values.
- **What does STARTTLS do?** It encrypts the SMTP connection before the login is sent.
- **What is CSRF?** Another site tricking your browser into submitting a form. A secret token blocks it.
- **How is SQL injection prevented?** All queries use `?` parameters.

## Limitations (state these honestly)

- Email OTP is weaker than an authenticator app or hardware key: whoever controls the mailbox gets the code.
- The email address is not verified at registration.
- "Sent" means Gmail accepted the message, not that it reached the inbox. Slow delivery can use up the 60 seconds.
- OTPs, sessions and lock counters are in memory; restarting logs everyone out and clears locks.
- No HTTPS between browser and app (local only).
- Someone who knows a username can deliberately lock it for 120 seconds.
- No password recovery.

**Future scope:** TOTP with an authenticator app, email verification, HTTPS, persistent rate limiting.
