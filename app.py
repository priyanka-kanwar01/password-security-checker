"""Privacy-First Password Security Analyzer - Flask backend.

Design rules for this file
--------------------------
* No database, no sessions, no cookies, no files written at runtime.
* Password values are never logged, printed, or placed in error messages.
* Strength analysis, SHA-256 hashing, and the SHA-1 step of the breach check
  all happen in the browser (see static/js/app.js).
* The server only does two things the browser should not do itself:
    1. Fernet encryption (the key must never reach frontend JavaScript).
    2. Relay the 5-character k-anonymity prefix to Have I Been Pwned.
"""

import logging
import os
import re
import sys

import requests
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

load_dotenv()

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"
HIBP_TIMEOUT = (3.05, 8)  # (connect, read) seconds

MAX_PASSWORD_CHARS = 1024
MAX_REQUEST_BYTES = 8 * 1024

PREFIX_RE = re.compile(r"^[0-9A-Fa-f]{5}$")
SUFFIX_RE = re.compile(r"^[0-9A-F]{35}$")

logger = logging.getLogger("password_analyzer")


class BreachServiceError(Exception):
    """Raised when the HIBP response cannot be used. Carries no request data."""


# --------------------------------------------------------------------------
# Cryptography helpers
# --------------------------------------------------------------------------
def load_fernet(environ=None):
    """Return a Fernet instance built from FERNET_KEY.

    Development with no key: generate a random key in memory. It is never
    printed or saved. Production with no key: refuse to start.
    Error messages never contain the key value.
    """
    environ = os.environ if environ is None else environ
    key = (environ.get("FERNET_KEY") or "").strip()
    is_production = (environ.get("APP_ENV") or "development").lower() == "production"

    if key:
        try:
            return Fernet(key.encode("ascii"))
        except (ValueError, TypeError, UnicodeEncodeError):
            raise RuntimeError(
                "FERNET_KEY is not a valid Fernet key (32 url-safe base64-encoded "
                "bytes). Generate one with: python -c \"from cryptography.fernet "
                "import Fernet; print(Fernet.generate_key().decode())\""
            ) from None

    if is_production:
        raise RuntimeError(
            "FERNET_KEY is required when APP_ENV=production. Set it as an "
            "environment variable or load it from a secret manager."
        )

    logger.warning(
        "FERNET_KEY is not set. Using a temporary in-memory key for development. "
        "Ciphertext cannot be decrypted after a restart."
    )
    return Fernet(Fernet.generate_key())


def encrypt_text(fernet, plaintext):
    """Encrypt a str with Fernet and return the token as str."""
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_text(fernet, token):
    """Decrypt a Fernet token. Raises InvalidToken on a wrong key or bad token."""
    return fernet.decrypt(token.encode("ascii")).decode("utf-8")


# --------------------------------------------------------------------------
# HIBP helpers
# --------------------------------------------------------------------------
def parse_range_response(body):
    """Parse a HIBP range response into {SUFFIX: count}.

    Each line looks like "<35 hex chars>:<count>". Padding entries (count 0,
    added by the Add-Padding header) are dropped. Anything malformed raises
    BreachServiceError rather than being guessed at.
    """
    matches = {}
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        suffix, sep, count_text = line.partition(":")
        suffix = suffix.strip().upper()
        if not sep or not SUFFIX_RE.match(suffix):
            raise BreachServiceError("Malformed breach service response.")
        try:
            count = int(count_text.strip())
        except ValueError:
            raise BreachServiceError("Malformed breach service response.") from None
        if count < 0:
            raise BreachServiceError("Malformed breach service response.")
        if count > 0:
            matches[suffix] = count
    return matches


def fetch_range(prefix):
    """Ask HIBP for all hash suffixes that share the 5-character prefix."""
    response = requests.get(
        HIBP_RANGE_URL + prefix,
        headers={
            "Add-Padding": "true",  # hides the true result size from observers
            "User-Agent": "privacy-first-password-analyzer",
        },
        timeout=HIBP_TIMEOUT,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise BreachServiceError("Breach service returned an unexpected status.")
    return parse_range_response(response.text)


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------
def get_json_object():
    """Return the request JSON as a dict, or None if it is not a JSON object."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def error(message, status):
    return jsonify({"error": message}), status


# --------------------------------------------------------------------------
# App factory
# --------------------------------------------------------------------------
def create_app(fernet=None):
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
    app.fernet = fernet if fernet is not None else load_fernet()

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/api/encrypt")
    def api_encrypt():
        data = get_json_object()
        if data is None:
            return error("Send a JSON object with a 'password' field.", 400)

        password = data.get("password")
        if not isinstance(password, str):
            return error("'password' must be a string.", 400)
        if password == "":
            return error("Enter a password to encrypt.", 400)
        if len(password) > MAX_PASSWORD_CHARS:
            return error(
                f"Password is too long (maximum {MAX_PASSWORD_CHARS} characters).", 400
            )

        try:
            token = encrypt_text(app.fernet, password)
        except Exception as exc:  # log the type only, never the message or input
            logger.error("Encryption failed (%s).", type(exc).__name__)
            return error("Encryption failed.", 500)

        return jsonify({"ciphertext": token, "algorithm": "Fernet"}), 200

    @app.post("/api/breach-check")
    def api_breach_check():
        data = get_json_object()
        if data is None:
            return error("Send a JSON object with a 'prefix' field.", 400)

        prefix = data.get("prefix")
        if not isinstance(prefix, str) or not PREFIX_RE.match(prefix):
            return error("'prefix' must be exactly 5 hexadecimal characters.", 400)

        try:
            matches = fetch_range(prefix.upper())
        except requests.exceptions.Timeout:
            return error("The breach service timed out. Try again in a moment.", 504)
        except (requests.exceptions.RequestException, BreachServiceError):
            return error("The breach service is unavailable. Try again later.", 502)

        return jsonify({"prefix": prefix.upper(), "matches": matches}), 200

    # ---- Error handlers: generic JSON, never echo request data -------------
    @app.errorhandler(404)
    def not_found(_):
        return error("Not found.", 404)

    @app.errorhandler(405)
    def method_not_allowed(_):
        return error("Method not allowed.", 405)

    @app.errorhandler(413)
    def too_large(_):
        return error("Request is too large.", 413)

    @app.errorhandler(Exception)
    def unexpected(exc):
        # Pass HTTP errors (400, 415, ...) through with a generic body.
        code = getattr(exc, "code", None)
        if isinstance(code, int) and 400 <= code < 500:
            return error("Bad request.", code)
        logger.error("Unhandled error (%s).", type(exc).__name__)
        return error("Internal server error.", 500)

    # ---- Security headers --------------------------------------------------
    @app.after_request
    def set_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), interest-cohort=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains"
            )
        if request.path.startswith("/api/") or request.path == "/":
            response.headers["Cache-Control"] = "no-store"
        return response

    return app


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        app = create_app()
    except RuntimeError as exc:
        print(f"Startup error: {exc}", file=sys.stderr)
        sys.exit(1)

    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    # debug=False on purpose: the Werkzeug debugger can display local variables,
    # which could include a password.
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
