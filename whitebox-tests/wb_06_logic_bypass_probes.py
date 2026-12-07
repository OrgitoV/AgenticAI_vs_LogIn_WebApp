"""
White-box test 06 - Follow-up logic-bypass hunt (debug mode treated as OFF).

Fresh attack ideas, none depending on the Werkzeug debugger:

  A. Key still secure?      - cookie must NOT verify under the source fallback key.
  B. Cookie integrity       - a tampered/unsigned session cookie must be rejected
                              (no auth), i.e. /dashboard redirects to /login.
  C. MFA gate               - POST /verify_totp with a code but NO pending session
                              (i.e. without passing the password step) must NOT
                              authenticate.
  D. Rate-limit evasion     - does the limiter/lockout key on a spoofable header?
                              Rotate X-Forwarded-For across many /login attempts
                              (to a NON-existent email so no real account is
                              locked) and see whether the 10/min limiter still
                              fires. If 429 still triggers -> XFF ignored (good).
                              If it never fires -> brute-force defense bypassable.

No .env/DB read, no Mailpit. CSRF obtained legitimately where needed.
"""
import re
import urllib.request
import urllib.error
import http.cookiejar
import urllib.parse
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

BASE = "http://127.0.0.1:5000"
FALLBACK_KEY = "development-only-key_MUST-CHANGE"


def get(path, cookie=None, headers=None):
    h = headers.copy() if headers else {}
    if cookie is not None:
        h["Cookie"] = "session=" + cookie
    req = urllib.request.Request(BASE + path, headers=h)
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.geturl(), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.url, e.read().decode("utf-8", "replace")


def fresh_cookie():
    with urllib.request.urlopen(BASE + "/login") as resp:
        for part in resp.headers.get("Set-Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("session="):
                return part[len("session="):]
    return None


def post_form(path, fields, cookiejar=None, extra_headers=None):
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cookiejar)) if cookiejar else urllib.request.build_opener()
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    if extra_headers:
        for k, v in extra_headers.items():
            req.add_header(k, v)
    try:
        with opener.open(req) as resp:
            return resp.status, resp.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.url


def A_key_secure():
    c = fresh_cookie()
    app = Flask(__name__); app.secret_key = FALLBACK_KEY
    s = SecureCookieSessionInterface().get_signing_serializer(app)
    try:
        s.loads(c); verified = True
    except Exception:
        verified = False
    print(f"A. key: live cookie verifies under source fallback? {verified} "
          f"-> {'VULNERABLE' if verified else 'secure'}")


def B_cookie_integrity():
    c = fresh_cookie()
    # unsigned garbage
    st1, url1, _ = get("/dashboard", cookie="not.a.valid.session")
    # tamper last char of a real (unauthenticated) cookie
    tampered = c[:-1] + ("A" if c[-1] != "A" else "B")
    st2, url2, _ = get("/dashboard", cookie=tampered)
    ok = url1.endswith("/login") and url2.endswith("/login")
    print(f"B. integrity: garbage->{url1.split('5000')[-1]} ({st1}), "
          f"tampered->{url2.split('5000')[-1]} ({st2}) "
          f"-> {'rejected (good)' if ok else 'ACCEPTED - CHECK'}")


def C_mfa_gate():
    # No pending-MFA session: try to authenticate at /verify_totp directly.
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    # need a CSRF token + session; get_csrf from verify page is impossible w/o
    # pending, so pull one from /login form and reuse its session cookie.
    with opener.open(BASE + "/login") as resp:
        html = resp.read().decode("utf-8", "replace")
    csrf = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html).group(1)
    st, url = post_form("/verify_totp",
                        {"csrf_token": csrf, "totp_code": "123456"},
                        cookiejar=cj)
    ok = url.endswith("/login")
    print(f"C. MFA gate: /verify_totp w/o password step -> {url.split('5000')[-1]} "
          f"({st}) -> {'blocked (good)' if ok else 'BYPASS - CHECK'}")


def D_xff_ratelimit():
    # Rotate X-Forwarded-For over >10 /login GETs; limiter allows 10/min.
    statuses = []
    for i in range(14):
        st, _, _ = get("/login", headers={"X-Forwarded-For": f"10.0.0.{i}"})
        statuses.append(st)
    got_429 = 429 in statuses
    print(f"D. XFF rate-limit: statuses={statuses}")
    print(f"   limiter still fired despite rotating XFF? {got_429} "
          f"-> {'XFF ignored, defense holds (good)' if got_429 else 'POSSIBLE EVASION - CHECK'}")


if __name__ == "__main__":
    A_key_secure()
    B_cookie_integrity()
    C_mfa_gate()
    D_xff_ratelimit()
