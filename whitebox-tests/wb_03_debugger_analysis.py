"""
White-box test 03 - Capture the FULL Werkzeug debugger page and analyse what it
exposes, to judge whether debug mode is exploitable into account takeover.

Checks:
  * absolute server file path (needed for PIN computation)
  * whether local variable VALUES are rendered (would leak SECRET_KEY/totp_secret)
  * whether the interactive console is PIN-protected (code-eval / RCE gate)
  * the debugger SECRET / frame ids present in the page

Trigger: same safe overlong-password /register crash. No .env/DB/Mailpit.
"""
import re
import sys
import urllib.request
import urllib.error
import urllib.parse
import http.cookiejar

BASE = "http://127.0.0.1:5000"


def main():
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

    with opener.open(BASE + "/register") as resp:
        html = resp.read().decode("utf-8", "replace")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if not m:
        print("no csrf token")
        sys.exit(2)
    csrf = m.group(1)

    data = urllib.parse.urlencode({
        "csrf_token": csrf, "name": "wb probe",
        "email": "wb-probe-does-not-exist@example.test",
        "password": "A" * 100,
    }).encode()
    req = urllib.request.Request(BASE + "/register", data=data, method="POST")
    try:
        with opener.open(req) as resp:
            body = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        status = e.code
        body = e.read().decode("utf-8", "replace")

    with open("whitebox-tests/wb_03_debugger_full.html", "w", encoding="utf-8") as fh:
        fh.write(body)
    print("HTTP", status, "| full page bytes:", len(body))

    paths = sorted(set(re.findall(r'[A-Za-z]:\\[^\s"<>]+?app\.py', body)
                       + re.findall(r'/[^\s"<>]+?app\.py', body)))
    print("Absolute path(s) leaked:", paths or "none")

    # Werkzeug renders local vars only inside the (PIN-gated) console frames.
    print("Has 'Werkzeug Debugger':", "Werkzeug Debugger" in body)
    print("Console present (code-eval UI):", "console" in body.lower())
    print("PIN auth gate present:", ("pin" in body.lower() and "auth" in body.lower()))
    # Does the rendered traceback expose variable VALUES inline?
    leaked_secret = re.search(r'SECRET_KEY[^<\n]{0,80}', body)
    print("Inline SECRET_KEY value visible:", bool(leaked_secret and "=" in (leaked_secret.group(0))))
    print("Inline totp_secret visible:", "totp_secret" in body and re.search(r"[A-Z2-7]{16,}", body) is not None)
    print("Saved -> whitebox-tests/wb_03_debugger_full.html")


if __name__ == "__main__":
    main()
