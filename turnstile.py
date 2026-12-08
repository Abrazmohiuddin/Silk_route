"""Cloudflare Turnstile (CAPTCHA) for Silk Route.

Server-side verification is mandatory and fails closed: a missing token,
a network error, a timeout or any unexpected answer counts as a failure.

Batch 7A:
  * verify() returns a TurnstileResult with a reason, so the page can say
    "expired, try again" instead of a generic error;
  * the hostname Cloudflare reports must be one of TURNSTILE_HOSTNAMES, and
    the action must match the form (register, login, forgot, resend);
  * one retry on a network error or Cloudflare "internal-error", with the
    same idempotency key, so a retry is never counted as a token reuse.
Secrets and tokens are never logged or put in an exception message.
"""

import json
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid

SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
TOKEN_MAX_LENGTH = 2048  # Cloudflare's documented maximum

# Cloudflare's published dummy secrets (for local testing only).
DUMMY_SECRET_PREFIXES = ("1x0000000000000000000000000000000", "2x0000000000000000000000000000000",
                         "3x0000000000000000000000000000000")

DEV_HOSTNAMES = ("localhost", "127.0.0.1")

# Actions used by the forms (data-action on the widget). Cloudflare allows
# up to 32 characters: letters, digits, "_" and "-".
ACTIONS = ("register", "login", "forgot", "resend")


class TurnstileResult:
    """ok: bool. reason: ok | missing | invalid | expired | mismatch | unavailable | skipped"""

    def __init__(self, ok: bool, reason: str):
        self.ok = ok
        self.reason = reason

    def __bool__(self):
        return self.ok

    @property
    def message(self) -> str:
        return {
            "missing": "Please complete the CAPTCHA check and try again.",
            "expired": "The CAPTCHA check expired. Please complete it again.",
            "invalid": "The CAPTCHA check failed. Please try again.",
            "mismatch": "The CAPTCHA check failed. Please reload the page and try again.",
            "unavailable": "The CAPTCHA service couldn't be reached. Please try again in a moment.",
        }.get(self.reason, "")


class TurnstileConfig:
    def __init__(self, app_env: str):
        self.app_env = app_env
        self.site_key = (os.getenv("TURNSTILE_SITE_KEY") or "").strip()
        self.secret_key = (os.getenv("TURNSTILE_SECRET_KEY") or "").strip()
        raw_hosts = (os.getenv("TURNSTILE_HOSTNAMES") or "").strip().lower()
        hosts = tuple(h.strip() for h in raw_hosts.split(",") if h.strip())
        if not hosts and app_env == "development":
            hosts = DEV_HOSTNAMES
        self.hostnames = hosts
        self.timeout = 5

    @property
    def uses_test_keys(self) -> bool:
        return self.secret_key.startswith(DUMMY_SECRET_PREFIXES)

    @property
    def state(self) -> str:
        """enforced | dev_disabled | unavailable"""
        has_site, has_secret = bool(self.site_key), bool(self.secret_key)
        if has_site and has_secret:
            if self.app_env != "development" and self.uses_test_keys:
                return "unavailable"  # Cloudflare test keys are never allowed outside development
            if not self.hostnames:
                return "unavailable"  # production must say which hostnames are ours
            return "enforced"
        if not has_site and not has_secret and self.app_env == "development":
            return "dev_disabled"
        return "unavailable"

    def problems(self):
        state = self.state
        if state == "dev_disabled":
            return ["Turnstile keys are not set: CAPTCHA is SKIPPED (allowed only because APP_ENV=development)."]
        if state == "unavailable":
            if self.site_key and self.secret_key and self.uses_test_keys:
                return ["Cloudflare TEST Turnstile keys are refused outside APP_ENV=development: registration is blocked."]
            if self.site_key and self.secret_key and not self.hostnames:
                return ["TURNSTILE_HOSTNAMES is not set (e.g. silkroute.example.com): registration is blocked."]
            return ["TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must both be set: registration is blocked."]
        return []


def _siteverify(config: TurnstileConfig, fields: dict):
    """One call to Siteverify. Returns the JSON dict, or None on a network/format error."""
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        SITEVERIFY_URL,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=config.timeout) as resp:
            if resp.status != 200:
                return None
            result = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return result if isinstance(result, dict) else None


def verify(config: TurnstileConfig, token: str, remote_ip: str = None, action: str = None) -> TurnstileResult:
    """Ask Cloudflare whether this token is genuine, unused, for our hostname and this form.
    Never raises."""
    if config.state != "enforced":
        return TurnstileResult(False, "unavailable")
    token = (token or "").strip()
    if not token:
        return TurnstileResult(False, "missing")
    if len(token) > TOKEN_MAX_LENGTH:
        return TurnstileResult(False, "invalid")

    fields = {"secret": config.secret_key, "response": token, "idempotency_key": str(uuid.uuid4())}
    if remote_ip:
        fields["remoteip"] = remote_ip

    result = _siteverify(config, fields)
    if result is None or "internal-error" in (result.get("error-codes") or []):
        result = _siteverify(config, fields)  # one retry, same idempotency key
    if result is None:
        return TurnstileResult(False, "unavailable")

    if result.get("success") is not True:
        codes = result.get("error-codes") or []
        if "timeout-or-duplicate" in codes:
            return TurnstileResult(False, "expired")
        if "internal-error" in codes:
            return TurnstileResult(False, "unavailable")
        if "missing-input-secret" in codes or "invalid-input-secret" in codes:
            return TurnstileResult(False, "unavailable")  # our configuration, not the student's fault
        return TurnstileResult(False, "invalid")

    # Cloudflare's test keys answer with a fixed hostname and no action, so
    # these two checks apply to real keys only (test keys are development-only).
    if not config.uses_test_keys:
        hostname = str(result.get("hostname") or "").lower()
        if hostname not in config.hostnames:
            return TurnstileResult(False, "mismatch")
        if action and str(result.get("action") or "") != action:
            return TurnstileResult(False, "mismatch")
    return TurnstileResult(True, "ok")


def verify_turnstile(config: TurnstileConfig, token: str, remote_ip: str = None) -> bool:
    """Batch 3 interface, kept for compatibility: True only when Cloudflare confirms the token."""
    return verify(config, token, remote_ip).ok
