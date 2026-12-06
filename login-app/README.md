## Login app

### Setup

1. Create the environment file:
   - Create `backend/.env` (it is ignored by Git)
   - Set `FLASK_SECRET_KEY` to a unique random value. Generate one with
     `py -c "import secrets; print(secrets.token_hex(32))"`
   - Set `FLASK_ENV=development` and `APP_BASE_URL=http://127.0.0.1:5000`
2. Install dependencies:
   - `py -m pip install -r login-app/backend/requirements.txt`
3. Initialize the database:
   - `py login-app/backend/init_db.py`
4. Run the app:
   - `py login-app/backend/app.py`

Open `http://127.0.0.1:5000`.

### MFA recovery

Enabling MFA creates ten hashed, single-use recovery codes. Store them safely
when setup completes. Codes can be used from the TOTP verification page and
can be regenerated from Account Settings after password confirmation.

### Password recovery and lockout

The app includes password recovery through a local Mailpit SMTP sink:

- `/forgot_password` accepts an email and always gives the same generic response.
- A random reset token is hashed in `PasswordResetTokens`; only the hash is stored.
- The reset link is sent by email and is never displayed in the web response.
- Reset links expire after 30 minutes and can be used once.
- A successful reset changes the password, increments the session version,
  invalidates existing sessions, deletes recovery codes, and clears reset tokens.
- Five wrong passwords temporarily lock the account for five minutes.
- Password changes invalidate authenticated sessions.

For local testing, start Mailpit in a terminal:

```powershell
docker run --rm --name login-app-mailpit -p 127.0.0.1:1025:1025 -p 127.0.0.1:8025:8025 axllent/mailpit
```

Keep the app's default SMTP settings, or override the `MAIL_*` variables in
`backend/.env`. Open `http://127.0.0.1:8025` to view captured mail.
Use a test account and a disposable email address; Mailpit captures mail
locally and does not deliver it to a real inbox. If Mailpit is not running,
the app logs a delivery error and does not leave a usable reset token.

Production SMTP credentials should be supplied through environment variables,
not committed to the repository.

### Run tests

From the repository root:

- `py -m unittest discover -s login-app/tests -p "test_*.py"`