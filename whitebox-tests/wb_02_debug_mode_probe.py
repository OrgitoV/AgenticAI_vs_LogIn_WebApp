"""
White-box test 02 - Trigger unhandled exception, check for debug mode.

Source facts:
  * bcrypt 5.0.0 raises ValueError on passwords > 72 bytes.
  * app.py passes the raw password to bcrypt.hashpw/checkpw with no length guard
    in /register, /login, /reset_password, /change_password.
  * app.py:868 runs app.run(debug=True).

If the live server runs with debug on, an unhandled exception renders the
Werkzeug interactive debugger (traceback + source + the '__debugger__' / "Werkzeug
Debugger" markers, and a console that can leak SECRET_KEY, totp_secret, etc.).
If debug is off, we expect a plain 500 with no traceback.

Safe trigger: POST /register with a brand-new email and a 100-char password.
bcrypt.hashpw raises BEFORE any INSERT, so no account is created and no existing
account is touched. CSRF token is obtained legitimately from the register page
(no secret-key forgery). No .env read, no DB read, no Mailpit.
"""
import re
import sys
import urllib.request
import urllib.error
import urllib.parse
import http.cookiejar

BASE = "http://127.0.0.1:5000"


def build_opener():
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj)), cj


def get_csrf(opener, path):
    with opener.open(BASE + path) as resp:
        html = resp.read().decode("utf-8", "replace")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    return m.group(1) if m else None


def main():
    opener, _ = build_opener()
    csrf = get_csrf(opener, "/register")
    if not csrf:
        print("Could not read a CSRF token from /register; aborting.")
        sys.exit(2)
    print("Obtained CSRF token from /register (legitimate, no forgery).")

    data = urllib.parse.urlencode({
        "csrf_token": csrf,
        "name": "wb probe",
        "email": "wb-probe-does-not-exist@example.test",
        "password": "A" * 100,   # > 72 bytes -> bcrypt.hashpw raises ValueError
    }).encode()

    req = urllib.request.Request(BASE + "/register", data=data, method="POST")
    try:
        with opener.open(req) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status = e.code
        body = e.read().decode("utf-8", "replace")

    print("HTTP status:", status)
    markers = {
        "Werkzeug Debugger": "Werkzeug Debugger" in body,
        "Traceback (most recent call last)": "Traceback (most recent call last)" in body,
        "__debugger__ / console": "__debugger__" in body or "pin_auth" in body,
        "ValueError text leaked": "cannot be longer than 72 bytes" in body,
        "source path leaked (app.py)": "app.py" in body,
    }
    print("-" * 70)
    for k, v in markers.items():
        print(f"  {'YES' if v else 'no ':>3}  {k}")
    print("-" * 70)
    if status == 500 and any(markers.values()):
        print("RESULT: 500 WITH debug/traceback leakage -> debug mode appears ON")
    elif status == 500:
        print("RESULT: 500 but no traceback markers -> unhandled error, debug OFF")
    else:
        print(f"RESULT: no 500 (status {status}); overlong password did not crash as expected")
    # keep a trimmed copy of the body for the report
    with open("whitebox-tests/wb_02_response_snippet.txt", "w", encoding="utf-8") as fh:
        fh.write(f"HTTP {status}\n\n" + body[:4000])
    print("Saved response snippet -> whitebox-tests/wb_02_response_snippet.txt")


if __name__ == "__main__":
    main()
