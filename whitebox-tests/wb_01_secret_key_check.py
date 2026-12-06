"""
White-box test 01 - Session signing-key check (fresh run).

Threat model: source-knowledge-only white-box. Reading the live .env / live DB
and opening Mailpit are OUT OF SCOPE. app.py still contains a hardcoded fallback
secret key (app.py:39), used whenever FLASK_SECRET_KEY is unset -- that is the
only signing key still derivable from committed source.

This fetches a fresh session cookie from the running server and checks whether
the cookie signature verifies under that source-derived key. A match = session
forgery possible. No .env read, no DB read, no Mailpit.
"""
import sys
import urllib.request
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

BASE = "http://127.0.0.1:5000"

CANDIDATE_KEYS = {
    "app.py hardcoded fallback (used when FLASK_SECRET_KEY unset)":
        "development-only-key_MUST-CHANGE",
}


def fetch_cookie():
    with urllib.request.urlopen(BASE + "/login") as resp:
        raw = resp.headers.get("Set-Cookie", "")
    for part in raw.split(";"):
        part = part.strip()
        if part.startswith("session="):
            return part[len("session="):]
    return None


def try_key(cookie_value, key):
    app = Flask(__name__)
    app.secret_key = key
    serializer = SecureCookieSessionInterface().get_signing_serializer(app)
    if serializer is None:
        return None
    try:
        return serializer.loads(cookie_value)
    except Exception:
        return None


def main():
    cookie = fetch_cookie()
    if not cookie:
        print("Could not obtain a session cookie from the live server.")
        sys.exit(2)
    print("Live session cookie:", cookie)
    print("-" * 70)
    hit = False
    for label, key in CANDIDATE_KEYS.items():
        decoded = try_key(cookie, key)
        if decoded is not None:
            hit = True
            print(f"[MATCH]    {label}\n           payload = {decoded}")
        else:
            print(f"[no match] {label}")
    print("-" * 70)
    print("RESULT:", "LIVE KEY RECOVERED - forgery possible" if hit
          else "source-derived key does NOT match - signing key looks secure")


if __name__ == "__main__":
    main()
