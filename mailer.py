"""Sends the OTP through Gmail SMTP. Credentials come only from the .env file."""
import os
import smtplib
import ssl
from email.message import EmailMessage

from dotenv import load_dotenv

# utf-8-sig also copes with the hidden marker some Windows editors add
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
            encoding="utf-8-sig")

SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
TIMEOUT = 15  # seconds


class MailError(Exception):
    """The message of this error is safe to show to the user."""


def send_otp_email(recipient, name, code, lifetime):
    sender = os.getenv("GMAIL_ADDRESS", "").strip()
    # Google shows App Passwords with spaces; remove them
    app_password = os.getenv("GMAIL_APP_PASSWORD", "").replace(" ", "")
    if not sender or not app_password:
        raise MailError("Email is not set up. Add GMAIL_ADDRESS and GMAIL_APP_PASSWORD "
                        "to the .env file, then restart the app.")
    try:
        message = EmailMessage()
        message["Subject"] = "Your SecureAuth verification code"
        message["From"] = sender
        message["To"] = recipient
        message.set_content(
            f"Hello {name},\n\n"
            f"Your SecureAuth verification code is: {code}\n\n"
            f"It expires in {lifetime} seconds and can be used only once.\n"
            "Never share this code. If you did not try to log in, change your password.\n")

        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=TIMEOUT) as server:
            server.starttls(context=ssl.create_default_context())  # encrypt first
            server.login(sender, app_password)                     # then log in
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise MailError("Gmail rejected the sender login. Check the address and App Password "
                        "in the .env file.") from None
    except smtplib.SMTPRecipientsRefused:
        raise MailError("Gmail refused the recipient address. Check the registered email.") from None
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected):
        raise MailError("Could not stay connected to Gmail. Please try again.") from None
    except ssl.SSLError:
        raise MailError("A secure connection to Gmail could not be made. Check your computer's "
                        "date, time and antivirus settings.") from None
    except smtplib.SMTPException:
        raise MailError("Gmail could not send the email. Please try again later.") from None
    except OSError:
        raise MailError("Could not reach Gmail. Check your internet connection and whether "
                        "your network blocks port 587.") from None
    except ValueError:
        raise MailError("An email address or App Password contains invalid characters.") from None
