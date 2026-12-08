"""Outgoing email for Silk Route (verification and password-reset codes).

Backends, chosen with MAIL_BACKEND in .env:
  brevo    real delivery through the Brevo HTTP API (Batch 7A, recommended)
  smtp     real delivery through any SMTP server (Gmail, Brevo SMTP relay, ...)
  console  development only: prints the email to the terminal instead of
           sending it. Refused unless APP_ENV=development.

send_email() returns only when the mail server has accepted the message
and raises MailError otherwise, so callers never report a send that did
not happen. Nothing here logs an email body (which contains the code).
"""

import json
import os
import smtplib
import urllib.error
import urllib.request
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr


BREVO_API_URL = "https://api.brevo.com/v3/smtp/email"


class MailError(Exception):
    """Email could not be sent. The message never contains the email body."""


class MailConfig:
    def __init__(self, app_env: str):
        self.app_env = app_env
        self.backend = (os.getenv("MAIL_BACKEND") or "").strip().lower()
        self.host = (os.getenv("SMTP_HOST") or "").strip()
        self.port = int((os.getenv("SMTP_PORT") or "587").strip() or 587)
        self.username = (os.getenv("SMTP_USERNAME") or "").strip()
        self.password = os.getenv("SMTP_PASSWORD") or ""
        self.use_tls = (os.getenv("SMTP_USE_TLS") or "true").strip().lower() in ("1", "true", "yes", "on")
        self.mail_from = (os.getenv("MAIL_FROM") or "").strip()
        self.reply_to = (os.getenv("MAIL_REPLY_TO") or "").strip()
        self.brevo_api_key = (os.getenv("BREVO_API_KEY") or "").strip()
        self.timeout = 20

    # "smtp", "console", or None when email cannot be used in this environment
    @property
    def mode(self):
        if self.backend == "console":
            return "console" if self.app_env == "development" else None
        if self.backend in ("smtp", "brevo"):
            return self.backend if not self.problems() else None
        return None

    @property
    def is_console(self) -> bool:
        return self.mode == "console"

    @property
    def available(self) -> bool:
        return self.mode is not None

    def problems(self):
        """Configuration problems, for the startup log. Never includes secrets."""
        issues = []
        if self.backend not in ("brevo", "smtp", "console"):
            issues.append("MAIL_BACKEND must be 'brevo', 'smtp' or 'console' (email sending is disabled).")
            return issues
        if self.backend == "console":
            if self.app_env != "development":
                issues.append("MAIL_BACKEND=console is refused outside APP_ENV=development (email sending is disabled).")
            return issues
        if self.reply_to and "@" not in parseaddr(self.reply_to)[1]:
            issues.append("MAIL_REPLY_TO is not a valid address (email sending is disabled).")
        if self.backend == "brevo":
            if not self.brevo_api_key:
                issues.append("BREVO_API_KEY is not set (email sending is disabled).")
            if not self.mail_from:
                issues.append("MAIL_FROM is not set (email sending is disabled).")
            elif "@" not in parseaddr(self.mail_from)[1]:
                issues.append("MAIL_FROM is not a valid address (email sending is disabled).")
            return issues
        for name, value in (("SMTP_HOST", self.host), ("SMTP_USERNAME", self.username),
                            ("SMTP_PASSWORD", self.password), ("MAIL_FROM", self.mail_from)):
            if not value:
                issues.append(f"{name} is not set (email sending is disabled).")
        from_addr = parseaddr(self.mail_from)[1]
        if self.mail_from and "@" not in from_addr:
            issues.append("MAIL_FROM is not a valid address (email sending is disabled).")
        return issues

    def warnings(self):
        notes = []
        from_addr = parseaddr(self.mail_from)[1].lower()
        free_domains = ("gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com")
        if self.backend == "brevo" and from_addr.rpartition("@")[2] in free_domains:
            notes.append(
                "MAIL_FROM uses a free mailbox domain. Brevo replaces such sender addresses and codes may land "
                "in spam. Use an address on your own authenticated domain before launch."
            )
        if self.backend == "smtp" and from_addr and self.username and from_addr != self.username.lower():
            notes.append(
                "MAIL_FROM address differs from SMTP_USERNAME. Gmail rewrites or rejects this unless "
                "the address is a verified 'Send mail as' alias; other providers need it verified as a sender."
            )
        if self.backend == "smtp" and not self.use_tls and self.port != 465:
            notes.append("SMTP_USE_TLS is off: the SMTP password would be sent without encryption.")
        return notes


def send_email(config: MailConfig, to_address: str, subject: str, text_body: str) -> None:
    mode = config.mode
    if mode is None:
        raise MailError("Email delivery is not configured.")

    if mode == "console":
        # Development only (MailConfig refuses console mode in any other APP_ENV).
        print("\n" + "=" * 60, flush=True)
        print("[SILK ROUTE DEV EMAIL - NOT SENT, console backend]", flush=True)
        print(f"To: {to_address}\nSubject: {subject}\n", flush=True)
        print(text_body, flush=True)
        print("=" * 60 + "\n", flush=True)
        return

    if mode == "brevo":
        _send_brevo(config, to_address, subject, text_body)
        return

    msg = EmailMessage()
    msg["From"] = config.mail_from
    msg["To"] = to_address
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    domain = parseaddr(config.mail_from)[1].rpartition("@")[2] or None
    msg["Message-ID"] = make_msgid(domain=domain)
    if config.reply_to:
        msg["Reply-To"] = config.reply_to
    msg.set_content(text_body)

    try:
        context = ssl.create_default_context()
        if config.port == 465:
            server = smtplib.SMTP_SSL(config.host, config.port, timeout=config.timeout, context=context)
        else:
            server = smtplib.SMTP(config.host, config.port, timeout=config.timeout)
        with server:
            server.ehlo()
            if config.use_tls and config.port != 465:
                server.starttls(context=context)
                server.ehlo()
            if config.username:
                server.login(config.username, config.password)
            refused = server.send_message(msg)
            if refused:
                raise MailError("The mail server refused the recipient.")
    except MailError:
        raise
    except smtplib.SMTPAuthenticationError:
        raise MailError("SMTP login failed (check SMTP_USERNAME / SMTP_PASSWORD).") from None
    except smtplib.SMTPRecipientsRefused:
        raise MailError("The mail server refused the recipient address.") from None
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"SMTP error: {type(exc).__name__}") from None


def _send_brevo(config: MailConfig, to_address: str, subject: str, text_body: str) -> None:
    """Brevo transactional email API. Success is HTTP 201 with a messageId.
    Error messages carry only the HTTP status and Brevo's error code, never the
    API key or the email body."""
    name, addr = parseaddr(config.mail_from)
    sender = {"email": addr}
    if name:
        sender["name"] = name
    payload = {
        "sender": sender,
        "to": [{"email": to_address}],
        "subject": subject,
        "textContent": text_body,
    }
    if config.reply_to:
        r_name, r_addr = parseaddr(config.reply_to)
        payload["replyTo"] = {"email": r_addr, **({"name": r_name} if r_name else {})}
    req = urllib.request.Request(
        BREVO_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"api-key": config.brevo_api_key, "Content-Type": "application/json",
                 "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=config.timeout) as resp:
            status = resp.status
            body = resp.read(4096)
    except urllib.error.HTTPError as exc:
        code = ""
        try:
            code = str(json.loads(exc.read(4096).decode("utf-8")).get("code") or "")[:40]
        except (ValueError, AttributeError, OSError):
            pass
        hint = {401: " (check BREVO_API_KEY)", 429: " (Brevo rate or daily limit reached)"}.get(exc.code, "")
        raise MailError(f"Brevo refused the email: HTTP {exc.code}{' ' + code if code else ''}{hint}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise MailError(f"Brevo could not be reached: {type(exc).__name__}") from None
    if status != 201:
        raise MailError(f"Brevo answered HTTP {status} instead of 201.")
    try:
        if not json.loads(body.decode("utf-8")).get("messageId"):
            raise ValueError
    except (ValueError, AttributeError):
        raise MailError("Brevo's answer had no messageId.") from None
